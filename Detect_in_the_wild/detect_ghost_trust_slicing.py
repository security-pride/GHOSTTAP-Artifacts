#!/usr/bin/env python3
"""
GhostTrust Vulnerability Detector with Backward Slicing

漏洞模式检测：
1. 自定义窗口动画：overridePendingTransition() 或 Window.setWindowAnimations()
2. PictureInPictureParams.Builder 对象创建
3. Builder.setTitle(CharSequence) - CharSequence 为 508-1016KB UTF-8
4. param = Builder.build()
5. enterPictureInPictureMode(param)

使用 Backward Slicing 追踪参数构造过程，提取代码切片供大模型分析
"""

import sys
import logging
import json
import os
import time
import re
from collections import defaultdict
from androguard.misc import AnalyzeAPK
from androguard.util import set_log
from androguard.core.analysis.analysis import MethodAnalysis, ClassAnalysis

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False
    logging.warning("requests module not installed. LLM analysis will not be available. Install with: pip install requests")

try:
    set_log("ERROR")
except:
    pass  # 忽略 set_log 错误，避免多次导入冲突

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)


class BackwardSlicer:
    """后向切片器：从目标API调用向后追踪参数构造"""
    
    def __init__(self, dx):
        self.dx = dx
        self.visited_methods = set()
        
    def find_ghost_trust_pattern(self, method):
        """
        在方法中查找 GhostTrust 漏洞模式
        返回: {
            'has_window_animation': bool,  # 是否有自定义窗口动画
            'animation_methods': [],       # 动画相关调用
            'has_builder': bool,
            'has_setTitle': bool,
            'has_build': bool,
            'has_enterPiP': bool,
            'setTitle_instructions': [],
            'all_related_instructions': [],
            'string_construction': [],
            'estimated_string_size': 0
        }
        """
        result = {
            'has_window_animation': False,
            'animation_methods': [],
            'has_builder': False,
            'has_setTitle': False,
            'has_build': False,
            'has_enterPiP': False,
            'setTitle_instructions': [],
            'all_related_instructions': [],
            'string_construction': [],
            'estimated_string_size': 0
        }
        
        if not method.get_code():
            return result
        
        instructions = list(method.get_instructions())
        
        for idx, ins in enumerate(instructions):
            ins_name = ins.get_name()
            output = ins.get_output()
            output_lower = output.lower()
            
            # 检测窗口动画方法
            if ins_name.startswith('invoke'):
                # overridePendingTransition
                if 'overridependingtransition' in output_lower:
                    result['has_window_animation'] = True
                    result['animation_methods'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'overridePendingTransition'
                    })
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'animation_call'
                    })
                
                # setWindowAnimations
                if 'setwindowanimations' in output_lower:
                    result['has_window_animation'] = True
                    result['animation_methods'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'setWindowAnimations'
                    })
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'animation_call'
                    })
                
                # getWindow (可能用于设置动画)
                if 'getwindow' in output_lower:
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'getWindow_call'
                    })
            
            # 检测 PictureInPictureParams.Builder 构造
            if ins_name.startswith('new-instance'):
                if 'pictureinpictureparams$builder' in output_lower:
                    result['has_builder'] = True
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'builder_create'
                    })
                elif 'stringbuilder' in output_lower or 'stringbuffer' in output_lower:
                    result['string_construction'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'stringbuilder_create'
                    })
            
            # 检测方法调用
            if ins_name.startswith('invoke'):
                # setTitle 调用
                if 'settitle' in output_lower and 'pictureinpictureparams' in output_lower:
                    result['has_setTitle'] = True
                    result['setTitle_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'setTitle_call'
                    })
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'setTitle_call'
                    })
                
                # build() 调用
                if 'build' in output_lower and 'pictureinpictureparams' in output_lower:
                    result['has_build'] = True
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'build_call'
                    })
                
                # enterPictureInPictureMode 调用
                if 'enterpictureinpicturemode' in output_lower:
                    result['has_enterPiP'] = True
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'enterPiP_call'
                    })
                
                # StringBuilder.append 调用
                if 'append' in output_lower and ('stringbuilder' in output_lower or 'stringbuffer' in output_lower):
                    result['string_construction'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'append_call'
                    })
                
                # StringBuilder.toString 调用
                if 'tostring' in output_lower:
                    result['string_construction'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'toString_call'
                    })
            
            # 检测大字符串常量
            if ins_name in ['const-string', 'const-string/jumbo']:
                try:
                    literals = ins.get_literals()
                    if literals:
                        s = literals[0]
                        if isinstance(s, str):
                            size = len(s.encode('utf-8'))
                            if size > result['estimated_string_size']:
                                result['estimated_string_size'] = size
                            # 记录较大的字符串（>10KB）
                            if size > 10 * 1024:
                                result['string_construction'].append({
                                    'index': idx,
                                    'instruction': f"{ins_name} [string size: {size} bytes]",
                                    'type': 'large_const_string',
                                    'size': size
                                })
                except:
                    pass
        
        return result


class GhostTrustSlicingDetector:
    """使用代码切片的 GhostTrust 漏洞检测器"""
    
    # 漏洞阈值：508KB - 1016KB UTF-8
    MIN_STRING_SIZE = 508 * 1024  # 508KB
    MAX_STRING_SIZE = 1016 * 1024  # 1016KB
    
    # 用于初步筛选的较低阈值
    PRELIMINARY_THRESHOLD = 50 * 1024  # 50KB
    
    def __init__(self, apk_path, analysis_results=None):
        self.apk_path = apk_path
        self.start_time = time.time()
        logger.info(f"Analyzing {apk_path}...")
        
        if analysis_results:
            self.a, self.d, self.dx = analysis_results
        else:
            self.a, self.d, self.dx = AnalyzeAPK(apk_path)
            
        self.slicer = BackwardSlicer(self.dx)
        self.results = []
        self.code_slices = []
        
    def _analyze_method_for_ghost_trust(self, method):
        """
        分析单个方法是否包含完整的 GhostTrust 漏洞模式
        """
        pattern = self.slicer.find_ghost_trust_pattern(method)
        
        # 必须同时满足：
        # 1. 有窗口动画
        # 2. 有 PiP Builder
        # 3. 有 setTitle
        # 4. 有 enterPiP
        if not pattern['has_window_animation']:
            return None
        
        if not pattern['has_builder']:
            return None
        
        if not pattern['has_setTitle']:
            return None
            
        if not pattern['has_enterPiP']:
            return None
        
        return pattern
    
    def _extract_code_slice(self, method, pattern_info, include_callee_methods=True):
        """
        从方法中提取与漏洞相关的代码切片
        """
        slice_info = {
            'method_name': method.full_name if hasattr(method, 'full_name') else str(method),
            'class_name': method.class_name if hasattr(method, 'class_name') else 'Unknown',
            'pattern_info': pattern_info,
            'bytecode': [],
            'related_methods': [],
            'summary': ''
        }
        
        # 获取完整的字节码
        if method.get_code():
            instructions = list(method.get_instructions())
            for idx, ins in enumerate(instructions):
                slice_info['bytecode'].append({
                    'index': idx,
                    'instruction': f"{ins.get_name()} {ins.get_output()}",
                    'is_key_instruction': self._is_key_instruction(ins, pattern_info)
                })
        
        # 跨方法追踪
        if include_callee_methods:
            slice_info['related_methods'] = self._extract_related_methods(method, pattern_info)
        
        # 生成摘要
        summary_parts = []
        if pattern_info['has_window_animation']:
            anim_types = [m['type'] for m in pattern_info['animation_methods']]
            summary_parts.append(f"Window animations: {', '.join(set(anim_types))}")
        if pattern_info['has_builder']:
            summary_parts.append("Creates PictureInPictureParams.Builder")
        if pattern_info['has_setTitle']:
            summary_parts.append("Calls setTitle()")
        if pattern_info['has_build']:
            summary_parts.append("Calls build()")
        if pattern_info['has_enterPiP']:
            summary_parts.append("Calls enterPictureInPictureMode()")
        if pattern_info['string_construction']:
            summary_parts.append(f"String construction detected ({len(pattern_info['string_construction'])} operations)")
        if pattern_info['estimated_string_size'] > 0:
            size_kb = pattern_info['estimated_string_size'] / 1024
            summary_parts.append(f"Estimated string size: {size_kb:.1f}KB")
        if slice_info['related_methods']:
            summary_parts.append(f"Cross-method tracing: {len(slice_info['related_methods'])} related methods")
        
        slice_info['summary'] = "; ".join(summary_parts)
        
        return slice_info
    
    def _is_key_instruction(self, ins, pattern_info):
        """判断指令是否是关键的"""
        output_lower = ins.get_output().lower()
        ins_name = ins.get_name()
        
        key_patterns = [
            'pictureinpictureparams',
            'settitle',
            'enterpictureinpicturemode',
            'overridependingtransition',
            'setwindowanimations',
            'getwindow',
            'stringbuilder',
            'stringbuffer',
            'append',
            'tostring'
        ]
        
        return any(pattern in output_lower for pattern in key_patterns) or \
               (ins_name in ['const-string', 'const-string/jumbo'])
    
    def _extract_related_methods(self, method, pattern_info, max_depth=3):
        """递归向后追踪被调用的方法"""
        related_methods = []
        visited_methods = set()
        
        def _recursive_trace(m, current_depth=0, parent_call_idx=0):
            if current_depth >= max_depth:
                return
            
            if not m or not m.get_code():
                return
            
            method_sig = f"{m.class_name}->{m.name}" if hasattr(m, 'class_name') else str(m)
            if method_sig in visited_methods:
                return
            visited_methods.add(method_sig)
            
            instructions = list(m.get_instructions())
            
            for idx, ins in enumerate(instructions):
                if not ins.get_name().startswith('invoke'):
                    continue
                
                output = ins.get_output()
                output_lower = output.lower()
                
                if not any(pattern in output_lower for pattern in 
                          ['string', 'builder', 'append', 'char', 'construct', 'build']):
                    continue
                
                try:
                    method_match = self._parse_method_from_invoke(output)
                    if not method_match:
                        continue
                    
                    class_name, method_name, descriptor = method_match
                    method_key = f"{class_name}->{method_name}{descriptor}"
                    
                    target_method = self._find_method_by_signature(class_name, method_name, descriptor)
                    if target_method and target_method.get_code():
                        method_bytecode = []
                        for m_idx, m_ins in enumerate(target_method.get_instructions()):
                            method_bytecode.append({
                                'index': m_idx,
                                'instruction': f"{m_ins.get_name()} {m_ins.get_output()}",
                                'is_key': self._is_key_instruction(m_ins, pattern_info)
                            })
                        
                        related_methods.append({
                            'class': class_name,
                            'method': method_name,
                            'descriptor': descriptor,
                            'call_site_index': idx,
                            'parent_method': method_sig,
                            'depth': current_depth + 1,
                            'bytecode': method_bytecode,
                            'purpose': self._infer_method_purpose(output_lower),
                            'has_loop': self._detect_loop_in_method(target_method)
                        })
                        
                        _recursive_trace(target_method, current_depth + 1, idx)
                except:
                    pass
        
        _recursive_trace(method, current_depth=0)
        related_methods.sort(key=lambda x: (x['depth'], x['call_site_index']))
        
        return related_methods
    
    def _infer_method_purpose(self, output_lower):
        if 'append' in output_lower:
            return 'String append operation'
        elif 'tostring' in output_lower:
            return 'Convert to string'
        elif 'stringbuilder' in output_lower or 'stringbuffer' in output_lower:
            return 'StringBuilder operation'
        elif 'build' in output_lower:
            return 'Build/construct'
        else:
            return 'String construction'
    
    def _detect_loop_in_method(self, method):
        if not method.get_code():
            return False, 0
        
        try:
            instructions = list(method.get_instructions())
            loop_patterns = 0
            for ins in instructions:
                if ins.get_name().startswith('if-'):
                    loop_patterns += 1
            return loop_patterns > 0, loop_patterns
        except:
            return False, 0
    
    def _parse_method_from_invoke(self, invoke_output):
        pattern = r'L([^;]+);->(\w+)\(([^)]*)\)(.+)'
        match = re.search(pattern, invoke_output)
        
        if match:
            class_name = 'L' + match.group(1) + ';'
            method_name = match.group(2)
            descriptor = f"({match.group(3)}){match.group(4)}"
            return (class_name, method_name, descriptor)
        
        return None
    
    def _find_method_by_signature(self, class_name, method_name, descriptor):
        try:
            for dex in self.d:
                for cls in dex.get_classes():
                    if cls.get_name() == class_name:
                        for method in cls.get_methods():
                            if method.name == method_name:
                                return method
        except:
            pass
        return None
    
    def _check_string_size_vulnerability(self, pattern_info):
        """检查字符串大小是否在漏洞范围内"""
        estimated_size = pattern_info['estimated_string_size']
        has_string_construction = len(pattern_info['string_construction']) > 0
        
        if estimated_size >= self.MIN_STRING_SIZE and estimated_size <= self.MAX_STRING_SIZE:
            return (True, 'HIGH', f'Direct large string constant: {estimated_size/1024:.1f}KB')
        
        if has_string_construction:
            append_count = sum(1 for op in pattern_info['string_construction'] if op['type'] == 'append_call')
            
            if append_count > 5:
                return (True, 'MEDIUM', f'Loop-based string construction detected ({append_count} appends)')
            
            if estimated_size >= self.PRELIMINARY_THRESHOLD:
                return (True, 'MEDIUM', f'String construction with size {estimated_size/1024:.1f}KB')
        
        # 有完整的调用链
        if pattern_info['has_window_animation'] and pattern_info['has_setTitle'] and pattern_info['has_enterPiP']:
            return (True, 'LOW', 'Complete GhostTrust call chain detected, size cannot be determined statically')
        
        return (False, None, None)
    
    def run(self):
        """运行检测"""
        logger.info("Starting GhostTrust detection with slicing...")
        
        for dex in self.d:
            for cls in dex.get_classes():
                class_name = cls.get_name()
                
                for method in cls.get_methods():
                    pattern_info = self._analyze_method_for_ghost_trust(method)
                    
                    if pattern_info is None:
                        continue
                    
                    is_vulnerable, confidence, reason = self._check_string_size_vulnerability(pattern_info)
                    
                    if is_vulnerable:
                        code_slice = self._extract_code_slice(method, pattern_info)
                        
                        result = {
                            'class': class_name,
                            'method': method.name if hasattr(method, 'name') else str(method),
                            'confidence': confidence,
                            'reason': reason,
                            'pattern_info': {
                                'has_window_animation': pattern_info['has_window_animation'],
                                'animation_methods': [m['type'] for m in pattern_info['animation_methods']],
                                'has_builder': pattern_info['has_builder'],
                                'has_setTitle': pattern_info['has_setTitle'],
                                'has_build': pattern_info['has_build'],
                                'has_enterPiP': pattern_info['has_enterPiP'],
                                'estimated_string_size': pattern_info['estimated_string_size'],
                                'string_construction_ops': len(pattern_info['string_construction'])
                            }
                        }
                        
                        self.results.append(result)
                        self.code_slices.append(code_slice)
                        
                        logger.info(f"[!] Potential GhostTrust found in {class_name}->{method.name}")
        
        self.end_time = time.time()
        self.analysis_duration = self.end_time - self.start_time
        
        return self.results
    
    def get_llm_analysis_prompt(self, slice_index=0):
        """生成供大模型分析的提示"""
        if slice_index >= len(self.code_slices):
            return None
        
        code_slice = self.code_slices[slice_index]
        result = self.results[slice_index]
        
        prompt = f"""请分析以下 Android 字节码切片，判断是否存在 GhostTrust 漏洞。

## 漏洞模式
GhostTrust 漏洞通过以下步骤触发：
1. 设置自定义窗口动画：overridePendingTransition() 或 Window.setWindowAnimations()
2. 创建 PictureInPictureParams.Builder 对象
3. 调用 Builder.setTitle(CharSequence)，其中 CharSequence 为 508-1016KB UTF-8 字符串
4. 调用 Builder.build() 生成参数
5. 调用 enterPictureInPictureMode(param)

这种攻击模式利用自定义动画 + PiP 模式 + 大字符串来触发系统漏洞。

## 检测结果摘要
- 类名: {code_slice['class_name']}
- 方法名: {code_slice['method_name']}
- 检测概要: {code_slice['summary']}
- 当前置信度: {result['confidence']}
- 检测原因: {result['reason']}

## 主方法字节码
```
"""
        for line in code_slice['bytecode']:
            mark = ">>> " if line.get('is_key_instruction') else "    "
            prompt += f"{mark}{line['index']:04d}: {line['instruction']}\n"
        
        prompt += """```

## 相关指令标注
"""
        pattern = code_slice['pattern_info']
        if pattern['all_related_instructions']:
            prompt += "### 关键调用链:\n"
            for ins in pattern['all_related_instructions']:
                prompt += f"- [{ins['type']}] {ins['instruction']}\n"
        
        if pattern['animation_methods']:
            prompt += "\n### 窗口动画:\n"
            for anim in pattern['animation_methods']:
                prompt += f"- [{anim['type']}] {anim['instruction']}\n"
        
        if pattern['string_construction']:
            prompt += "\n### 字符串构造:\n"
            for ins in pattern['string_construction']:
                prompt += f"- [{ins['type']}] {ins['instruction']}\n"
        
        if code_slice.get('related_methods'):
            prompt += "\n## 相关方法（递归追踪）\n\n"
            
            methods_by_depth = {}
            for related in code_slice['related_methods']:
                depth = related.get('depth', 0)
                if depth not in methods_by_depth:
                    methods_by_depth[depth] = []
                methods_by_depth[depth].append(related)
            
            for depth in sorted(methods_by_depth.keys()):
                prompt += f"### 调用深度 #{depth}\n\n"
                for related in methods_by_depth[depth]:
                    parent = related.get('parent_method', 'Unknown')
                    has_loop, loop_count = related.get('has_loop', (False, 0))
                    loop_info = f"（检测到 {loop_count} 个循环跳转）" if has_loop else ""
                    
                    prompt += f"#### {related['class']}->{related['method']}{related['descriptor']}\n"
                    prompt += f"- 被调用方法: {parent}\n"
                    prompt += f"- 调用位置: 指令 #{related['call_site_index']}\n"
                    prompt += f"- 方法目的: {related['purpose']} {loop_info}\n"
                    prompt += "```\n"
                    for ins in related['bytecode']:
                        mark = ">>> " if ins.get('is_key') else "    "
                        prompt += f"{mark}{ins['index']:04d}: {ins['instruction']}\n"
                    prompt += "```\n\n"
        
        prompt += """
## 分析指南

### 第一步：确认窗口动画
1. 检查是否有 overridePendingTransition() 或 setWindowAnimations() 调用
2. 确认动画资源是否为自定义动画

### 第二步：追踪字符串来源
1. 从 setTitle() 的参数寄存器开始
2. 向后追踪到该寄存器的定义
3. 如果是外部方法调用的返回值，查看相应的被调用方法

### 第三步：估算字符串大小
- **直接大字符串**: 查找 const-string/jumbo 指令
- **循环构造**: 
  * 找到 const 常量（可能是循环次数）
  * 找到每次循环的 append 操作
  * 计算：每次大小 × 循环次数

### 第四步：综合判断
1. 是否同时存在：窗口动画 + PiP Builder + setTitle + enterPiP？
2. 这段代码是否构造了大字符串（508KB-1016KB）？
3. setTitle() 的参数是否最终来自这个大字符串？
4. 整体判断：这是否是一个真正的 GhostTrust 漏洞？

## 说明
- 关键指令用 >>> 标记
- 深度 #0 = 主方法（包含 PiP 调用）
- 深度 #1 = 主方法直接调用的方法
- 深度 #2+ = 嵌套调用的方法

## 请回答
1. **漏洞存在性**: YES / NO / UNCERTAIN
2. **置信度**: HIGH / MEDIUM / LOW
3. **推理过程**: 详细说明你的分析
4. **建议**: 如果是漏洞，给出修复建议
"""
        
        return prompt
    
    def print_report(self):
        """打印检测报告"""
        print("=" * 60)
        print(f"GhostTrust DETECTION REPORT (with Slicing): {self.apk_path}")
        print("=" * 60)
        
        if not self.results:
            print("\n[+] No GhostTrust vulnerabilities detected.")
        else:
            print(f"\n[!] Found {len(self.results)} potential GhostTrust vulnerabilities:\n")
            
            for i, result in enumerate(self.results):
                print(f"--- Finding #{i+1} ---")
                print(f"  Class: {result['class']}")
                print(f"  Method: {result['method']}")
                print(f"  Confidence: {result['confidence']}")
                print(f"  Reason: {result['reason']}")
                print(f"  Pattern Info:")
                for k, v in result['pattern_info'].items():
                    print(f"    - {k}: {v}")
                print()
        
        print("=" * 60)
        print(f"Analysis Time: {self.analysis_duration:.2f}s")
        print("=" * 60)
    
    def save_report(self, output_dir=None):
        """保存检测报告和代码切片"""
        if output_dir is None:
            output_dir = os.path.dirname(self.apk_path)
        
        apk_name = os.path.basename(self.apk_path).replace('.apk', '')
        
        report_file = os.path.join(output_dir, f"{apk_name}_ghosttrust_slicing_report.json")
        report = {
            'apk': self.apk_path,
            'apk_name': apk_name,
            'total_findings': len(self.results),
            'findings': self.results,
            'analysis_time_seconds': round(self.analysis_duration, 2)
        }
        
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        logger.info(f"Report saved to {report_file}")
        
        slices_file = os.path.join(output_dir, f"{apk_name}_code_slices.json")
        with open(slices_file, 'w', encoding='utf-8') as f:
            json.dump(self.code_slices, f, indent=2, ensure_ascii=False)
        
        logger.info(f"Code slices saved to {slices_file}")
        
        if self.code_slices:
            prompts_file = os.path.join(output_dir, f"{apk_name}_llm_prompts.txt")
            with open(prompts_file, 'w', encoding='utf-8') as f:
                for i in range(len(self.code_slices)):
                    prompt = self.get_llm_analysis_prompt(i)
                    f.write(f"{'='*60}\n")
                    f.write(f"PROMPT FOR FINDING #{i+1}\n")
                    f.write(f"{'='*60}\n\n")
                    f.write(prompt)
                    f.write("\n\n")
            
            logger.info(f"LLM prompts saved to {prompts_file}")
        
        return report_file


def parse_llm_verdict(analysis_text):
    """从LLM分析结果中提取漏洞判断"""
    if not analysis_text:
        return ('UNKNOWN', None, None)

    text_lower = analysis_text.lower()
    
    # 优先检查 VERDICT 行
    if '漏洞存在性' in analysis_text or 'vulnerability' in text_lower:
        for line in analysis_text.split('\n'):
            line_lower = line.lower()
            if '漏洞存在性' in line or 'vulnerability' in line_lower:
                if 'yes' in line_lower or '是' in line or '存在' in line:
                    verdict = 'YES'
                elif 'no' in line_lower or '否' in line or '不存在' in line:
                    verdict = 'NO'
                elif 'uncertain' in line_lower or '不确定' in line:
                    verdict = 'UNCERTAIN'
                else:
                    continue

                confidence = None
                if 'high' in line_lower or '高' in line:
                    confidence = 'HIGH'
                elif 'medium' in line_lower or '中' in line:
                    confidence = 'MEDIUM'
                elif 'low' in line_lower or '低' in line:
                    confidence = 'LOW'

                reasoning = analysis_text[:200].replace('\n', ' ').strip()
                return (verdict, confidence, reasoning)

    # 关键词兜底
    if any(w in text_lower for w in ['no', '不存在', '否', 'not vulnerable']):
        return ('NO', None, analysis_text[:200])
    if any(w in text_lower for w in ['yes', '是', '存在漏洞', 'vulnerable']):
        return ('YES', None, analysis_text[:200])
    if any(w in text_lower for w in ['uncertain', '不确定', 'unknown']):
        return ('UNCERTAIN', None, analysis_text[:200])

    return ('UNCERTAIN', None, analysis_text[:200])


def analyze_apk_with_llm(detector, api_key, base_url="https://api.deepseek.com/v1", 
                         model="deepseek-chat", output_dir=None):
    """使用 LLM 分析 APK 检测结果"""
    if not HAS_REQUESTS:
        logger.error("requests module not installed")
        return []
    
    if not detector.code_slices:
        logger.info("No code slices to analyze")
        return []

    logger.info(f"Starting LLM analysis with model {model}...")
    logger.info(f"Total slices to analyze: {len(detector.code_slices)}")

    enhanced_results = []
    
    for i in range(len(detector.code_slices)):
        prompt = detector.get_llm_analysis_prompt(i)
        if not prompt:
            continue
        
        logger.info(f"Analyzing slice {i+1}/{len(detector.code_slices)}...")
        
        try:
            response = requests.post(
                f"{base_url}/chat/completions",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json"
                },
                json={
                    "model": model,
                    "messages": [
                        {
                            "role": "system",
                            "content": "你是一个 Android 安全专家，擅长分析字节码和识别漏洞。请仔细分析提供的代码切片，判断是否存在 GhostTrust 漏洞。"
                        },
                        {
                            "role": "user",
                            "content": prompt
                        }
                    ],
                    "temperature": 0.3,
                    "max_tokens": 2000
                },
                timeout=60
            )
            
            response.raise_for_status()
            result = response.json()
            analysis_text = result['choices'][0]['message']['content']
            
            verdict, llm_confidence, reasoning = parse_llm_verdict(analysis_text)
            
            enhanced = {
                'finding_index': i + 1,
                'original_detection': detector.results[i],
                'llm_analysis': {
                    'success': True,
                    'analysis': analysis_text,
                    'tokens_used': result.get('usage', {})
                },
                'llm_verdict': verdict,
                'llm_confidence': llm_confidence,
                'llm_reasoning': reasoning
            }
            enhanced_results.append(enhanced)
            
            logger.info(f"  Verdict: {verdict}")
            
        except Exception as e:
            logger.error(f"LLM analysis failed: {e}")
            enhanced_results.append({
                'finding_index': i + 1,
                'original_detection': detector.results[i],
                'llm_analysis': {
                    'success': False,
                    'error': str(e)
                },
                'llm_verdict': 'UNKNOWN',
                'llm_confidence': None,
                'llm_reasoning': None
            })

    if output_dir is None:
        output_dir = os.path.dirname(detector.apk_path)

    apk_name = os.path.basename(detector.apk_path).replace('.apk', '')
    llm_report_file = os.path.join(output_dir, f"{apk_name}_llm_analysis.json")

    with open(llm_report_file, 'w', encoding='utf-8') as f:
        json.dump(enhanced_results, f, indent=2, ensure_ascii=False)

    logger.info(f"LLM analysis report saved to {llm_report_file}")

    # 打印摘要
    print("\n" + "=" * 60)
    print("LLM ANALYSIS SUMMARY")
    print("=" * 60)

    verdicts = {
        'YES': sum(1 for r in enhanced_results if r['llm_verdict'] == 'YES'),
        'NO': sum(1 for r in enhanced_results if r['llm_verdict'] == 'NO'),
        'UNCERTAIN': sum(1 for r in enhanced_results if r['llm_verdict'] == 'UNCERTAIN'),
        'UNKNOWN': sum(1 for r in enhanced_results if r['llm_verdict'] == 'UNKNOWN')
    }

    print(f"Total analyzed: {len(enhanced_results)}")
    print("\nLLM Verdicts:")
    print(f"  ✓ Real Vulnerabilities (YES): {verdicts['YES']}")
    print(f"  ✗ False Positives (NO): {verdicts['NO']}")
    print(f"  ? Uncertain: {verdicts['UNCERTAIN']}")
    print(f"  - Unknown: {verdicts['UNKNOWN']}")
    print("=" * 60)

    return enhanced_results


def batch_analyze_directory(directory, output_dir=None, enable_llm=False,
                           api_key=None, base_url="https://api.deepseek.com/v1",
                           model="deepseek-chat"):
    """批量分析目录中的所有APK文件"""
    from pathlib import Path
    
    apk_files = list(Path(directory).glob('**/*.apk'))
    if not apk_files:
        print(f"No APK files found in {directory}")
        return None

    print(f"Found {len(apk_files)} APK files")
    print("=" * 80)

    batch_start_time = time.time()
    all_results = []

    for idx, apk_file in enumerate(apk_files):
        print(f"\n[{idx+1}/{len(apk_files)}] Processing: {apk_file.name}")
        print("-" * 80)

        try:
            detector = GhostTrustSlicingDetector(str(apk_file))
            detector.run()

            report_dir = output_dir if output_dir else apk_file.parent
            detector.save_report(report_dir)

            apk_result = {
                'apk_path': str(apk_file),
                'apk_name': apk_file.name,
                'status': 'success',
                'total_findings': len(detector.results),
                'findings': detector.results,
                'analysis_time': round(detector.analysis_duration, 2),
                'llm_analyzed': False,
                'llm_results': None
            }

            if enable_llm and detector.code_slices:
                print(f"\n  Running LLM analysis for {apk_file.name}...")
                try:
                    llm_results = analyze_apk_with_llm(
                        detector=detector,
                        api_key=api_key,
                        base_url=base_url,
                        model=model,
                        output_dir=report_dir
                    )
                    apk_result['llm_analyzed'] = True
                    apk_result['llm_results'] = llm_results
                except Exception as e:
                    logger.error(f"LLM analysis failed for {apk_file.name}: {e}")
                    apk_result['llm_error'] = str(e)

            all_results.append(apk_result)

        except Exception as e:
            logger.error(f"Error processing {apk_file.name}: {e}")
            all_results.append({
                'apk_path': str(apk_file),
                'apk_name': apk_file.name,
                'status': 'error',
                'error': str(e),
                'analysis_time': 0
            })

    batch_end_time = time.time()
    batch_duration = batch_end_time - batch_start_time

    summary = generate_summary_report(all_results, batch_duration, output_dir or directory)
    return summary


def generate_summary_report(all_results, batch_duration, output_dir):
    """生成批量分析的汇总报告"""
    print("\n" + "=" * 80)
    print("BATCH ANALYSIS SUMMARY REPORT")
    print("=" * 80)

    successful = sum(1 for r in all_results if r['status'] == 'success')
    failed = sum(1 for r in all_results if r['status'] == 'error')
    total_findings = sum(r.get('total_findings', 0) for r in all_results)

    vulnerabilities = []
    false_positives = []
    uncertain = []

    for apk_result in all_results:
        if apk_result['status'] != 'success' or not apk_result.get('llm_results'):
            continue

        apk_name = apk_result['apk_name']
        for finding in apk_result['llm_results']:
            verdict = finding.get('llm_verdict', 'UNKNOWN')
            original = finding['original_detection']

            info = {
                'apk': apk_name,
                'class': original['class'],
                'method': original['method'],
                'original_confidence': original['confidence'],
                'llm_verdict': verdict,
                'llm_confidence': finding.get('llm_confidence'),
                'llm_reasoning': finding.get('llm_reasoning')
            }

            if verdict == 'YES':
                vulnerabilities.append(info)
            elif verdict == 'NO':
                false_positives.append(info)
            else:
                uncertain.append(info)

    print(f"\nTotal APKs: {len(all_results)}")
    print(f"  Successful: {successful}")
    print(f"  Failed: {failed}")
    print(f"  Total Findings: {total_findings}")
    print(f"\nLLM Analysis Results:")
    print(f"  ✓ Real Vulnerabilities (YES): {len(vulnerabilities)}")
    print(f"  ✗ False Positives (NO): {len(false_positives)}")
    print(f"  ? Uncertain: {len(uncertain)}")

    summary = {
        'analysis_type': 'batch_ghosttrust',
        'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
        'total_apks': len(all_results),
        'successful': successful,
        'failed': failed,
        'total_findings': total_findings,
        'classification': {
            'real_vulnerabilities': len(vulnerabilities),
            'false_positives': len(false_positives),
            'uncertain': len(uncertain)
        },
        'vulnerabilities': vulnerabilities,
        'false_positives': false_positives,
        'uncertain': uncertain,
        'all_results': all_results
    }

    summary_file = os.path.join(output_dir, 'ghosttrust_batch_summary.json')
    with open(summary_file, 'w', encoding='utf-8') as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print(f"\nSummary report saved to: {summary_file}")
    print("=" * 80)

    return summary


def main():
    if len(sys.argv) < 2:
        print("Usage: python detect_ghost_trust_slicing.py <apk_file_or_directory> [options]")
        print("\nOptions:")
        print("  --batch                  Batch mode: process directory of APKs")
        print("  --output <dir>           Output directory for reports")
        print("  --llm                    Enable LLM analysis")
        print("  --api-key <key>          OpenAI API Key (or set OPENAI_API_KEY env var)")
        print("  --base-url <url>         API base URL (default: https://api.deepseek.com/v1)")
        print("  --model <model>          Model name (default: deepseek-chat)")
        print("\nExamples:")
        print("  # Single APK detection")
        print("  python detect_ghost_trust_slicing.py app.apk")
        print("\n  # Single APK with LLM analysis")
        print("  export OPENAI_API_KEY='sk-...'")
        print("  python detect_ghost_trust_slicing.py app.apk --llm")
        print("\n  # Batch analysis with LLM")
        print("  python detect_ghost_trust_slicing.py /path/to/apks --batch --llm --output ./reports")
        sys.exit(1)

    path = sys.argv[1]

    output_dir = None
    enable_llm = False
    batch_mode = False
    api_key = os.environ.get('OPENAI_API_KEY')
    base_url = "https://api.deepseek.com/v1"
    model = "deepseek-chat"

    i = 2
    while i < len(sys.argv):
        if sys.argv[i] == '--output' and i + 1 < len(sys.argv):
            output_dir = sys.argv[i + 1]
            os.makedirs(output_dir, exist_ok=True)
            i += 2
        elif sys.argv[i] == '--batch':
            batch_mode = True
            i += 1
        elif sys.argv[i] == '--llm':
            enable_llm = True
            i += 1
        elif sys.argv[i] == '--api-key' and i + 1 < len(sys.argv):
            api_key = sys.argv[i + 1]
            i += 2
        elif sys.argv[i] == '--base-url' and i + 1 < len(sys.argv):
            base_url = sys.argv[i + 1]
            i += 2
        elif sys.argv[i] == '--model' and i + 1 < len(sys.argv):
            model = sys.argv[i + 1]
            i += 2
        else:
            print(f"Unknown option: {sys.argv[i]}")
            sys.exit(1)

    if not os.path.exists(path):
        print(f"Error: {path} not found")
        sys.exit(1)

    # 批量模式
    if batch_mode or os.path.isdir(path):
        if not os.path.isdir(path):
            print(f"Error: {path} is not a directory")
            sys.exit(1)

        if enable_llm and not api_key:
            print("\nError: LLM analysis enabled but no API key provided.")
            sys.exit(1)

        if enable_llm and not HAS_REQUESTS:
            print("\nError: requests module not installed.")
            sys.exit(1)

        batch_analyze_directory(
            directory=path,
            output_dir=output_dir,
            enable_llm=enable_llm,
            api_key=api_key,
            base_url=base_url,
            model=model
        )
        return

    # 单APK模式
    apk_path = path

    detector = GhostTrustSlicingDetector(apk_path)
    detector.run()
    detector.print_report()
    detector.save_report(output_dir)

    if detector.code_slices:
        print("\n" + "=" * 60)
        print("SAMPLE LLM ANALYSIS PROMPT (Finding #1)")
        print("=" * 60)
        print(detector.get_llm_analysis_prompt(0))

    if enable_llm:
        if not api_key:
            print("\nError: LLM analysis enabled but no API key provided.")
            sys.exit(1)

        if not HAS_REQUESTS:
            print("\nError: requests module not installed.")
            sys.exit(1)

        print("\n" + "=" * 60)
        print("STARTING LLM ANALYSIS")
        print("=" * 60)

        try:
            analyze_apk_with_llm(
                detector=detector,
                api_key=api_key,
                base_url=base_url,
                model=model,
                output_dir=output_dir
            )
        except Exception as e:
            print(f"\nLLM analysis failed: {e}")
            import traceback
            traceback.print_exc()


if __name__ == "__main__":
    main()

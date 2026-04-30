"""
GhostWindow Vulnerability Detector with Backward Slicing

漏洞模式检测：
1. getWindow().getAttributes().setTitle(getBomb())
2. setTitle内容为 254-508KB UTF-8字符串
3. flags = FLAG_NOT_FOCUSABLE | FLAG_NOT_TOUCHABLE | FLAG_NOT_TOUCH_MODAL

使用 Backward Slicing 追踪参数构造过程，提取代码切片供大模型分析
"""

import sys
import logging
import json
import os
import time
import re
import traceback
from pathlib import Path
from androguard.misc import AnalyzeAPK
from androguard.util import set_log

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
        
    def get_method_code(self, method):
        """获取方法的反编译代码（指令级别）"""
        if not method.get_code():
            return None
        
        code_lines = []
        code_lines.append(f"// Method: {method.full_name}")
        code_lines.append(f"// Class: {method.class_name}")
        code_lines.append("")
        
        instructions = list(method.get_instructions())
        for idx, ins in enumerate(instructions):
            addr = ins.get_address() if hasattr(ins, 'get_address') else idx
            code_lines.append(f"  {addr:04x}: {ins.get_name()} {ins.get_output()}")
        
        return "\n".join(code_lines)
    
    def find_window_settitle_pattern(self, method):
        """
        在方法中查找 Window.setTitle 调用模式
        返回: {
            'has_getWindow': bool,
            'has_getAttributes': bool,
            'has_setTitle': bool,
            'has_flags_setting': bool,
            'found_flags': set,
            'setTitle_instructions': [],
            'flags_instructions': [],
            'all_related_instructions': [],
            'string_construction': [],
            'estimated_string_size': 0
        }
        """
        result = {
            'has_getWindow': False,
            'has_getAttributes': False,
            'has_setTitle': False,
            'has_flags_setting': False,
            'found_flags': set(),
            'setTitle_instructions': [],
            'flags_instructions': [],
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
            
            # 检测 getWindow() 调用
            if ins_name.startswith('invoke'):
                if 'getwindow' in output_lower:
                    result['has_getWindow'] = True
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'getWindow_call'
                    })
                
                # 检测 getAttributes() 调用
                if 'getattributes' in output_lower and 'window' in output_lower:
                    result['has_getAttributes'] = True
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'getAttributes_call'
                    })
                
                # 检测 setTitle() 调用
                # 确保是 WindowManager.LayoutParams.setTitle，而不是其他类的setTitle
                if 'settitle' in output_lower:
                    # 检查是否是 LayoutParams 或 Window.Attributes 的 setTitle
                    if 'layoutparams' in output_lower or 'window$layoutparams' in output_lower or 'attributes' in output_lower:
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
            
            # 检测 StringBuilder 创建
            if ins_name.startswith('new-instance'):
                if 'stringbuilder' in output_lower or 'stringbuffer' in output_lower:
                    result['string_construction'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'stringbuilder_create'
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
                            
                            result['string_construction'].append({
                                'index': idx,
                                'instruction': f"{ins_name} {output}",
                                'type': 'const_string',
                                'size': size
                            })
                except:
                    pass
            
            # 检测 flags 设置
            # 查找对 WindowManager.LayoutParams.flags 字段的赋值
            if ins_name.startswith('iput') or ins_name.startswith('sput'):
                if 'flags' in output_lower and ('layoutparams' in output_lower or 'window' in output_lower):
                    result['has_flags_setting'] = True
                    result['flags_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'flags_assignment'
                    })
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'flags_assignment'
                    })
            
            # 检测 Flag 常量
            if ins_name.startswith('const'):
                try:
                    literals = ins.get_literals()
                    if literals:
                        val = literals[0]
                        if isinstance(val, int):
                            # FLAG_NOT_FOCUSABLE = 8 (0x8)
                            # FLAG_NOT_TOUCHABLE = 16 (0x10)
                            # FLAG_NOT_TOUCH_MODAL = 32 (0x20)
                            if val == 8 or (val & 8 == 8):
                                result['found_flags'].add(8)
                            if val == 16 or (val & 16 == 16):
                                result['found_flags'].add(16)
                            if val == 32 or (val & 32 == 32):
                                result['found_flags'].add(32)
                            
                            # 也可能是组合值
                            # 8 | 16 = 24
                            # 8 | 16 | 32 = 56
                            if val == 24 or val == 56:
                                result['found_flags'].add(8)
                                result['found_flags'].add(16)
                                if val == 56:
                                    result['found_flags'].add(32)
                                
                                result['flags_instructions'].append({
                                    'index': idx,
                                    'instruction': f"{ins_name} {output}",
                                    'type': 'flag_constant',
                                    'value': val
                                })
                except:
                    pass
        
        return result


class GhostWindowSlicingDetector:
    """使用代码切片的 GhostWindow 漏洞检测器"""
    
    # 漏洞阈值：254KB - 508KB UTF-8
    MIN_STRING_SIZE = 254 * 1024  # 254KB
    MAX_STRING_SIZE = 508 * 1024  # 508KB
    
    # 用于初步筛选的较低阈值（可能有循环构造）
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
        self.code_slices = []  # 存储提取的代码切片
        
    def _analyze_method_for_window_pattern(self, method):
        """
        分析单个方法是否包含 GhostWindow 漏洞模式
        """
        pattern = self.slicer.find_window_settitle_pattern(method)
        
        # 必要条件：至少要有 setTitle 调用
        if not pattern['has_setTitle']:
            return None
        
        # 增强检测：至少需要有flags设置或找到了关键flag常量
        if not (pattern['has_flags_setting'] or pattern['found_flags']):
            return None
        
        return pattern
    
    def _extract_code_slice(self, method, pattern_info, include_callee_methods=True):
        """
        从方法中提取与漏洞相关的代码切片
        
        Args:
            method: 目标方法
            pattern_info: 模式信息
            include_callee_methods: 是否包含被调用方法的代码（用于跨方法追踪）
        
        返回包含以下内容的切片：
        1. 主方法的完整字节码
        2. 被调用方法（涉及字符串构造）的字节码
        """
        # 拷贝一份模式信息并将 set 转为可序列化的 list
        normalized_pattern = dict(pattern_info)
        normalized_pattern['found_flags'] = sorted(list(pattern_info.get('found_flags', [])))

        slice_info = {
            'method_name': method.full_name if hasattr(method, 'full_name') else str(method),
            'class_name': method.class_name if hasattr(method, 'class_name') else 'Unknown',
            'pattern_info': normalized_pattern,
            'bytecode': [],
            'related_methods': [],  # 追踪的相关方法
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
        
        # 如果启用跨方法追踪，获取被调用方法的字节码
        if include_callee_methods:
            slice_info['related_methods'] = self._extract_related_methods(method, pattern_info)
        
        # 生成摘要
        summary_parts = []
        if pattern_info['has_getWindow']:
            summary_parts.append("Calls getWindow()")
        if pattern_info['has_getAttributes']:
            summary_parts.append("Calls getAttributes()")
        if pattern_info['has_setTitle']:
            summary_parts.append("Calls setTitle()")
        if pattern_info['has_flags_setting']:
            summary_parts.append("Sets window flags")
        if pattern_info['found_flags']:
            flags_str = ", ".join([str(f) for f in sorted(pattern_info['found_flags'])])
            summary_parts.append(f"Found flags: {flags_str}")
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
        """判断指令是否是关键的（Window相关或字符串构造）"""
        output_lower = ins.get_output().lower()
        ins_name = ins.get_name()
        
        key_patterns = [
            'window',
            'layoutparams',
            'attributes',
            'settitle',
            'flags',
            'stringbuilder',
            'stringbuffer',
            'append',
            'tostring'
        ]
        
        return any(pattern in output_lower for pattern in key_patterns) or \
               (ins_name in ['const-string', 'const-string/jumbo']) or \
               (ins_name.startswith('const') and 'flags' in str(pattern_info.get('flags_instructions', [])))
    
    def _extract_related_methods(self, method, pattern_info, max_depth=3):
        """
        递归向后追踪被调用的方法，获取参数来源
        支持多层嵌套调用（如 A -> B -> C -> D）
        
        Args:
            method: 目标方法
            pattern_info: 模式信息
            max_depth: 最大追踪深度（防止无限递归）
        
        返回按照调用深度组织的相关方法
        """
        related_methods = []
        visited_methods = set()
        
        def _recursive_trace(m, current_depth=0, parent_call_idx=0):
            """递归追踪方法"""
            if current_depth >= max_depth:
                return
            
            if not m or not m.get_code():
                return
            
            # 获取方法的完整签名用于去重
            method_sig = f"{m.class_name}->{m.name}" if hasattr(m, 'class_name') else str(m)
            if method_sig in visited_methods:
                return
            visited_methods.add(method_sig)
            
            instructions = list(m.get_instructions())
            
            # 扫描所有 invoke 指令
            for idx, ins in enumerate(instructions):
                if not ins.get_name().startswith('invoke'):
                    continue
                
                output = ins.get_output()
                output_lower = output.lower()
                
                # 只追踪与字符串构造相关的调用
                if not any(pattern in output_lower for pattern in 
                          ['string', 'builder', 'append', 'char', 'construct', 'build', 'bomb']):
                    continue
                
                # 尝试解析被调用方法
                try:
                    method_match = self._parse_method_from_invoke(output)
                    if not method_match:
                        continue
                    
                    class_name, method_name, descriptor = method_match
                    method_key = f"{class_name}->{method_name}{descriptor}"
                    
                    # 尝试获取目标方法
                    target_method = self._find_method_by_signature(class_name, method_name, descriptor)
                    if target_method and target_method.get_code():
                        # 检测循环
                        has_loop, loop_count = self._detect_loop_in_method(target_method)
                        
                        related_methods.append({
                            'depth': current_depth + 1,
                            'call_site_index': idx,
                            'parent_method': method_sig,
                            'method_signature': method_key,
                            'method_name': method_name,
                            'class_name': class_name,
                            'descriptor': descriptor,
                            'has_loop': has_loop,
                            'loop_count_estimate': loop_count,
                            'bytecode': self._get_method_bytecode(target_method),
                            'purpose': self._infer_method_purpose(output_lower)
                        })
                        
                        # 递归追踪
                        _recursive_trace(target_method, current_depth + 1, idx)
                except:
                    pass
        
        # 开始递归追踪
        _recursive_trace(method, current_depth=0)
        
        # 按深度和调用顺序排序
        related_methods.sort(key=lambda x: (x['depth'], x['call_site_index']))
        
        return related_methods
    
    def _get_method_bytecode(self, method):
        """获取方法字节码列表"""
        bytecode = []
        if method.get_code():
            instructions = list(method.get_instructions())
            for idx, ins in enumerate(instructions):
                bytecode.append({
                    'index': idx,
                    'instruction': f"{ins.get_name()} {ins.get_output()}"
                })
        return bytecode
    
    def _infer_method_purpose(self, output_lower):
        """推断方法的目的"""
        if 'bomb' in output_lower:
            return 'Generate bomb payload'
        elif 'append' in output_lower:
            return 'String append operation'
        elif 'tostring' in output_lower:
            return 'Convert to string'
        elif 'stringbuilder' in output_lower or 'stringbuffer' in output_lower:
            return 'StringBuilder operation'
        elif 'build' in output_lower:
            return 'Build/construct'
        elif 'create' in output_lower or 'make' in output_lower:
            return 'Create/make payload'
        else:
            return 'String construction'
    
    def _detect_loop_in_method(self, method):
        """
        检测方法中是否有循环
        返回：(has_loop, loop_count_estimate)
        """
        if not method.get_code():
            return False, 0
        
        try:
            instructions = list(method.get_instructions())
            # 简单的循环检测：查找 if-* 跳转指令和goto
            loop_patterns = 0
            for ins in instructions:
                ins_name = ins.get_name()
                if ins_name.startswith('if-') or ins_name.startswith('goto'):
                    loop_patterns += 1
            
            return loop_patterns > 0, loop_patterns
        except:
            return False, 0
    
    def _parse_method_from_invoke(self, invoke_output):
        """
        从 invoke 指令解析方法签名
        例如：{v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;
        返回：(class_name, method_name, descriptor)
        """
        import re
        # 模式：->方法名(参数类型)返回类型
        pattern = r'L([^;]+);->(\w+)\(([^)]*)\)(.+)'
        match = re.search(pattern, invoke_output)
        
        if match:
            class_name = 'L' + match.group(1) + ';'
            method_name = match.group(2)
            descriptor = f"({match.group(3)}){match.group(4)}"
            return (class_name, method_name, descriptor)
        
        return None
    
    def _find_method_by_signature(self, class_name, method_name, descriptor):
        """在 DEX 中查找指定签名的方法"""
        try:
            for dex in self.d:
                for cls in dex.get_classes():
                    if cls.get_name() == class_name:
                        for method in cls.get_methods():
                            if method.get_name() == method_name:
                                method_desc = method.get_descriptor()
                                if method_desc == descriptor:
                                    return method
        except:
            pass
        
        return None
    
    def _check_string_size_vulnerability(self, pattern_info):
        """
        检查是否满足GhostWindow漏洞条件：
        1. 必须有setTitle调用
        2. 必须设置了三个flags：8、16、32
        3. 字符串大小在254KB-508KB范围内（或有循环构造的迹象）
        返回: (is_vulnerable, confidence, reason)
        """
        estimated_size = pattern_info['estimated_string_size']
        required_flags = {8, 16, 32}
        has_required_flags = required_flags.issubset(pattern_info['found_flags'])
        has_settitle = pattern_info['has_setTitle']

        # 必须同时有setTitle和flags
        if not (has_settitle and has_required_flags):
            return (False, None, None)

        # 检查字符串大小
        if estimated_size >= self.MIN_STRING_SIZE and estimated_size <= self.MAX_STRING_SIZE:
            return (True, 'HIGH', f'setTitle({estimated_size/1024:.1f}KB) with all required flags (8|16|32)')

        # 检查循环构造（append操作超过5次且大小超过50KB）
        append_count = sum(1 for op in pattern_info['string_construction'] if op['type'] == 'append_call')
        if append_count > 5 and estimated_size >= self.PRELIMINARY_THRESHOLD:
            return (True, 'MEDIUM', f'Loop-based string construction ({append_count} appends, est {estimated_size/1024:.1f}KB) with all required flags')

        # 如果有setTitle和flags但大小不确定，标记为低置信度（需要LLM进一步分析）
        return (True, 'LOW', 'setTitle + required flags (8|16|32) detected, size needs LLM verification')
    
    def run(self):
        """运行检测"""
        logger.info("Starting GhostWindow detection with slicing...")

        # 需要过滤的前缀（以L开头，DEX类名格式）
        FILTER_PREFIXES = ("Landroidx/", "Landroid/")

        # 遍历所有DEX文件中的类
        for dex in self.d:
            for cls in dex.get_classes():
                class_name = cls.get_name()

                # 过滤androidx和android系统类
                if class_name.startswith(FILTER_PREFIXES):
                    continue

                for method in cls.get_methods():
                    pattern_info = self._analyze_method_for_window_pattern(method)

                    if pattern_info is None:
                        continue

                    # 检查是否满足漏洞条件
                    is_vulnerable, confidence, reason = self._check_string_size_vulnerability(pattern_info)

                    if is_vulnerable:
                        logger.info(f"Found potential GhostWindow vulnerability in {class_name}->{method.name}")

                        # 提取代码切片
                        code_slice = self._extract_code_slice(method, pattern_info, include_callee_methods=True)

                        result = {
                            'class': class_name,
                            'method': method.name if hasattr(method, 'name') else str(method),
                            'confidence': confidence,
                            'reason': reason,
                            'pattern_info': {
                                'has_getWindow': pattern_info['has_getWindow'],
                                'has_getAttributes': pattern_info['has_getAttributes'],
                                'has_setTitle': pattern_info['has_setTitle'],
                                'has_flags_setting': pattern_info['has_flags_setting'],
                                'found_flags': list(pattern_info['found_flags']),
                                'string_construction_count': len(pattern_info['string_construction']),
                                'estimated_string_size': pattern_info['estimated_string_size']
                            }
                        }

                        self.results.append(result)
                        self.code_slices.append(code_slice)

        self.end_time = time.time()
        self.analysis_duration = self.end_time - self.start_time

        return self.results
    
    def get_llm_analysis_prompt(self, slice_index=0):
        """
        生成供大模型分析的提示（包含多层跨方法追踪信息）
        """
        if slice_index >= len(self.code_slices):
            return None
        
        code_slice = self.code_slices[slice_index]
        result = self.results[slice_index]
        
        prompt = f"""请分析以下 Android 字节码切片，判断是否存在 GhostWindow 漏洞。

## 漏洞模式
GhostWindow 漏洞通过以下步骤触发：
1. 调用 getWindow().getAttributes().setTitle(getBomb())
2. setTitle() 的参数是一个 254-508KB UTF-8 字符串
3. 设置 Window flags: FLAG_NOT_FOCUSABLE | FLAG_NOT_TOUCHABLE | FLAG_NOT_TOUCH_MODAL
   - FLAG_NOT_FOCUSABLE = 8 (0x8)
   - FLAG_NOT_TOUCHABLE = 16 (0x10)
   - FLAG_NOT_TOUCH_MODAL = 32 (0x20)

## 检测结果摘要
- 类名: {code_slice['class_name']}
- 方法名: {code_slice['method_name']}
- 检测概要: {code_slice['summary']}
- 当前置信度: {result['confidence']}
- 检测原因: {result['reason']}

## 主方法字节码
```
"""
        # 添加字节码，标记关键指令
        for line in code_slice['bytecode']:
            mark = ">>> " if line.get('is_key_instruction') else "    "
            prompt += f"{mark}{line['index']:04d}: {line['instruction']}\n"
        
        prompt += """```

## 关键指令标注
"""
        # 添加关键指令
        pattern = code_slice['pattern_info']
        if pattern['all_related_instructions']:
            prompt += "### Window 调用链:\n"
            for ins in pattern['all_related_instructions']:
                prompt += f"- [{ins['type']}] {ins['instruction']}\n"
        
        if pattern['flags_instructions']:
            prompt += "\n### Flags 设置:\n"
            for ins in pattern['flags_instructions']:
                prompt += f"- [{ins['type']}] {ins['instruction']}\n"
        
        if pattern['string_construction']:
            prompt += "\n### 字符串构造:\n"
            for ins in pattern['string_construction']:
                ins_type = ins['type']
                size_info = f" (size: {ins.get('size', 0)} bytes)" if 'size' in ins else ""
                prompt += f"- [{ins_type}] {ins['instruction']}{size_info}\n"
        
        # 添加相关方法信息（支持多层嵌套）
        if code_slice.get('related_methods'):
            prompt += "\n## 相关方法（递归追踪 - 支持多层嵌套）\n\n"
            
            # 按深度分组
            methods_by_depth = {}
            for related in code_slice['related_methods']:
                depth = related.get('depth', 0)
                if depth not in methods_by_depth:
                    methods_by_depth[depth] = []
                methods_by_depth[depth].append(related)
            
            for depth in sorted(methods_by_depth.keys()):
                prompt += f"### 调用深度 #{depth}\n\n"
                for related in methods_by_depth[depth]:
                    prompt += f"**方法**: {related['method_signature']}\n"
                    prompt += f"**用途**: {related['purpose']}\n"
                    if related['has_loop']:
                        prompt += f"**循环检测**: YES (估计 {related['loop_count_estimate']} 次迭代)\n"
                    prompt += "```\n"
                    for bc in related['bytecode'][:50]:  # 限制显示前50行
                        prompt += f"  {bc['index']:04d}: {bc['instruction']}\n"
                    if len(related['bytecode']) > 50:
                        prompt += f"  ... ({len(related['bytecode']) - 50} more lines)\n"
                    prompt += "```\n\n"
        
        prompt += """
## 分析指南

### 第一步：追踪字符串来源
1. 从 setTitle() 的参数寄存器开始
2. 向后追踪到该寄存器的定义
3. 如果是外部方法调用的返回值，查看相应的被调用方法（如 getBomb()）

### 第二步：估算字符串大小
- **直接大字符串**: 查找 const-string/jumbo 指令
- **循环构造**: 
  * 找到 const 常量（可能是循环次数）
  * 找到每次循环的 append 操作
  * 计算：每次大小 × 循环次数
- **目标范围**: 254KB - 508KB UTF-8

### 第三步：验证 Flags 设置
检查是否设置了以下 flags：
- FLAG_NOT_FOCUSABLE = 8
- FLAG_NOT_TOUCHABLE = 16
- FLAG_NOT_TOUCH_MODAL = 32（可选但常见）

### 第四步：综合判断
1. 这段代码是否调用了 getWindow().getAttributes().setTitle()？
2. setTitle() 的参数是否构造了大字符串（254KB-508KB）？
   - 检查所有层级的方法（从 depth #1 到 #N）
   - 如果有循环，计算最终大小
3. 是否设置了必需的 Window flags？
4. 整体判断：这是否是一个真正的 GhostWindow 漏洞？

## 输出格式
请提供以下信息：
1. **漏洞存在性**: YES/NO/UNCERTAIN
2. **置信度**: HIGH/MEDIUM/LOW
3. **字符串大小估算**: 具体数值或范围
4. **Flags 验证**: 列出找到的 flags
5. **详细分析**: 解释你的判断依据

## 说明
- 关键指令用 >>> 标记
- 深度 #0 = 主方法（包含 Window 调用）
- 深度 #1 = 主方法直接调用的方法
- 深度 #2+ = 嵌套调用的方法
"""
        
        return prompt
    
    def print_report(self):
        """打印检测报告"""
        print("=" * 60)
        print(f"GhostWindow DETECTION REPORT (with Slicing): {self.apk_path}")
        print("=" * 60)
        
        if not self.results:
            print("\n[+] No GhostWindow vulnerabilities detected.")
        else:
            print(f"\n[!] Found {len(self.results)} potential GhostWindow vulnerabilities:\n")
            
            for i, result in enumerate(self.results):
                print(f"--- Finding #{i+1} ---")
                print(f"  Class: {result['class']}")
                print(f"  Method: {result['method']}")
                print(f"  Confidence: {result['confidence']}")
                print(f"  Reason: {result['reason']}")
                print(f"  Pattern Info:")
                for k, v in result['pattern_info'].items():
                    print(f"    {k}: {v}")
                print()
        
        print("=" * 60)
        print(f"Analysis Time: {self.analysis_duration:.2f}s")
        print("=" * 60)
    
    def save_report(self, output_dir=None):
        """保存检测报告和代码切片"""
        if output_dir is None:
            output_dir = os.path.dirname(self.apk_path)
        
        apk_name = os.path.basename(self.apk_path).replace('.apk', '')
        
        # 保存主报告
        report_file = os.path.join(output_dir, f"{apk_name}_ghostwindow_slicing_report.json")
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
        
        # 保存代码切片
        slices_file = os.path.join(output_dir, f"{apk_name}_ghostwindow_code_slices.json")
        with open(slices_file, 'w', encoding='utf-8') as f:
            json.dump(self.code_slices, f, indent=2, ensure_ascii=False)
        
        logger.info(f"Code slices saved to {slices_file}")
        
        # 保存 LLM 分析提示
        if self.code_slices:
            prompts_file = os.path.join(output_dir, f"{apk_name}_ghostwindow_llm_prompts.txt")
            with open(prompts_file, 'w', encoding='utf-8') as f:
                for i in range(len(self.code_slices)):
                    f.write("=" * 80 + "\n")
                    f.write(f"PROMPT FOR FINDING #{i+1}\n")
                    f.write("=" * 80 + "\n\n")
                    f.write(self.get_llm_analysis_prompt(i))
                    f.write("\n\n")
            
            logger.info(f"LLM prompts saved to {prompts_file}")
        
        return report_file


class LLMAnalyzer:
    """使用 LLM 分析代码切片"""
    
    def __init__(self, api_key, base_url="https://api.deepseek.com/v1", model="deepseek-chat"):
        """
        初始化 LLM 分析器
        
        Args:
            api_key: OpenAI API Key
            base_url: API 基础 URL（可以用于 OpenAI 兼容的其他服务）
            model: 使用的模型名称
        """
        if not HAS_REQUESTS:
            raise ImportError("requests module is required for LLM analysis. Install with: pip install requests")
        
        self.api_key = api_key
        self.base_url = base_url.rstrip('/')
        self.model = model
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
    
    def analyze_slice(self, prompt, temperature=0.3, max_tokens=2000):
        """
        使用 LLM 分析单个代码切片
        
        Args:
            prompt: 分析提示
            temperature: 温度参数（0-1，越低越确定）
            max_tokens: 最大响应长度
        
        Returns:
            {
                'success': bool,
                'analysis': str,  # LLM 的分析结果
                'error': str      # 错误信息（如果失败）
            }
        """
        try:
            payload = {
                "model": self.model,
                "messages": [
                    {
                        "role": "system",
                        "content": "你是一个 Android 安全专家，擅长分析字节码和识别漏洞。请仔细分析提供的代码切片，判断是否存在 GhostWindow 漏洞。"
                    },
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                "temperature": temperature,
                "max_tokens": max_tokens
            }
            
            response = requests.post(
                f"{self.base_url}/chat/completions",
                headers=self.headers,
                json=payload,
                timeout=60
            )
            
            response.raise_for_status()
            result = response.json()
            
            analysis_text = result['choices'][0]['message']['content']
            
            return {
                'success': True,
                'analysis': analysis_text,
                'error': None,
                'model': self.model,
                'tokens_used': result.get('usage', {})
            }
            
        except requests.exceptions.RequestException as e:
            return {
                'success': False,
                'analysis': None,
                'error': f"API request failed: {str(e)}"
            }
        except Exception as e:
            return {
                'success': False,
                'analysis': None,
                'error': f"Unexpected error: {str(e)}"
            }
    
    def batch_analyze(self, prompts, progress_callback=None):
        """
        批量分析多个切片
        
        Args:
            prompts: 提示列表
            progress_callback: 进度回调函数 callback(current, total)
        
        Returns:
            分析结果列表
        """
        results = []
        total = len(prompts)
        
        for i, prompt in enumerate(prompts):
            if progress_callback:
                progress_callback(i + 1, total)
            
            result = self.analyze_slice(prompt)
            results.append(result)
            
            # 添加延迟以避免 API 限流
            if i < total - 1:
                time.sleep(0.5)
        
        return results


def parse_llm_verdict(analysis_text):
    """
    从LLM分析结果中提取漏洞判断
    返回: ('YES'|'NO'|'UNCERTAIN'|'UNKNOWN', confidence, reasoning)
    """
    if not analysis_text:
        return ('UNKNOWN', None, None)
    
    text_lower = analysis_text.lower()
    neg_words = ['no', '不存在', '否', 'not', 'false', '误报']
    pos_words = ['yes', '是', '存在漏洞', 'vulnerable', '确实存在漏洞', 'ghostwindow漏洞', '满足漏洞条件']
    unc_words = ['uncertain', '不确定', '无法确定', 'unknown']
    
    def has_word(words, target):
        return any(w in target for w in words)
    
    # 查找明确的判断标记
    if '漏洞存在性' in analysis_text or 'vulnerability' in text_lower:
        # 尝试提取判断
        for line in analysis_text.split('\n'):
            line_lower = line.lower()
            if '漏洞存在性' in line or 'vulnerability' in line_lower or 'exists' in line_lower:
                # 先判断否定，再判断肯定，避免“存在性”被误判为“存在”
                verdict = None
                if has_word(neg_words, line_lower):
                    verdict = 'NO'
                elif has_word(pos_words, line_lower):
                    verdict = 'YES'
                elif has_word(unc_words, line_lower):
                    verdict = 'UNCERTAIN'
                if verdict is None:
                    continue
                
                # 提取置信度
                confidence = None
                if 'high' in line_lower or '高' in line:
                    confidence = 'HIGH'
                elif 'medium' in line_lower or '中' in line:
                    confidence = 'MEDIUM'
                elif 'low' in line_lower or '低' in line:
                    confidence = 'LOW'
                
                # 提取简短理由（取分析的前200字符）
                reasoning = analysis_text[:200].replace('\n', ' ').strip()
                
                return (verdict, confidence, reasoning)
    
    # 如果没有明确标记，根据关键词推断
    if any(word in text_lower for word in ['not vulnerable', '不是漏洞', '误报', 'false positive', 'safe code', '正常实现']):
        return ('NO', None, analysis_text[:200])
    if any(word in text_lower for word in ['vulnerable', '确实存在漏洞', '是ghostwindow漏洞', '满足漏洞条件']):
        return ('YES', None, analysis_text[:200])
    if any(word in text_lower for word in unc_words):
        return ('UNCERTAIN', None, analysis_text[:200])
    
    return ('UNCERTAIN', None, analysis_text[:200])


def analyze_apk_with_llm(detector, api_key, base_url="https://api.deepseek.com/v1", 
                         model="deepseek-chat", output_dir=None):
    """
    使用 LLM 分析 APK 检测结果
    
    Args:
        detector: GhostWindowSlicingDetector 实例（已运行过 run()）
        api_key: OpenAI API Key
        base_url: API 基础 URL
        model: 使用的模型
        output_dir: 输出目录
    
    Returns:
        LLM 分析结果
    """
    if not detector.code_slices:
        logger.info("No code slices to analyze")
        return []
    
    logger.info(f"Starting LLM analysis with model {model}...")
    logger.info(f"Total slices to analyze: {len(detector.code_slices)}")
    
    analyzer = LLMAnalyzer(api_key, base_url, model)
    
    # 生成所有提示
    prompts = []
    for i in range(len(detector.code_slices)):
        prompt = detector.get_llm_analysis_prompt(i)
        if prompt:
            prompts.append(prompt)
    
    # 批量分析
    def progress_callback(current, total):
        logger.info(f"Analyzing slice {current}/{total}...")
    
    llm_results = analyzer.batch_analyze(prompts, progress_callback)
    
    # 整合结果并解析判断
    enhanced_results = []
    for i, (original_result, llm_result) in enumerate(zip(detector.results, llm_results)):
        # 解析LLM判断
        verdict, llm_confidence, reasoning = parse_llm_verdict(
            llm_result.get('analysis') if llm_result.get('success') else None
        )
        
        enhanced = {
            'finding_index': i + 1,
            'original_detection': original_result,
            'llm_analysis': llm_result,
            'llm_verdict': verdict,  # YES/NO/UNCERTAIN/UNKNOWN
            'llm_confidence': llm_confidence,
            'llm_reasoning': reasoning
        }
        enhanced_results.append(enhanced)
    
    # 保存 LLM 分析结果
    if output_dir is None:
        output_dir = os.path.dirname(detector.apk_path)
    
    apk_name = os.path.basename(detector.apk_path).replace('.apk', '')
    llm_report_file = os.path.join(output_dir, f"{apk_name}_ghostwindow_llm_analysis.json")
    
    with open(llm_report_file, 'w', encoding='utf-8') as f:
        json.dump(enhanced_results, f, indent=2, ensure_ascii=False)
    
    logger.info(f"LLM analysis report saved to {llm_report_file}")
    
    # 打印摘要
    print("\n" + "=" * 60)
    print("LLM ANALYSIS SUMMARY")
    print("=" * 60)
    
    successful = sum(1 for r in llm_results if r['success'])
    failed = sum(1 for r in llm_results if not r['success'])
    
    print(f"Total analyzed: {len(llm_results)}")
    print(f"Successful: {successful}")
    print(f"Failed: {failed}")
    
    # 统计判断结果
    verdicts = {
        'YES': sum(1 for r in enhanced_results if r['llm_verdict'] == 'YES'),
        'NO': sum(1 for r in enhanced_results if r['llm_verdict'] == 'NO'),
        'UNCERTAIN': sum(1 for r in enhanced_results if r['llm_verdict'] == 'UNCERTAIN'),
        'UNKNOWN': sum(1 for r in enhanced_results if r['llm_verdict'] == 'UNKNOWN')
    }
    
    print(f"\nLLM Verdicts:")
    print(f"  Real Vulnerabilities (YES): {verdicts['YES']}")
    print(f"  False Positives (NO): {verdicts['NO']}")
    print(f"  Uncertain: {verdicts['UNCERTAIN']}")
    print(f"  Unknown: {verdicts['UNKNOWN']}")
    
    if successful > 0:
        total_tokens = sum(r.get('tokens_used', {}).get('total_tokens', 0) 
                          for r in llm_results if r['success'])
        print(f"\nTotal tokens used: {total_tokens}")
    
    print("\n" + "-" * 60)
    for i, result in enumerate(enhanced_results):
        print(f"\nFinding #{i+1}:")
        print(f"  Class: {result['original_detection']['class']}")
        print(f"  Method: {result['original_detection']['method']}")
        print(f"  Original Confidence: {result['original_detection']['confidence']}")
        print(f"  LLM Verdict: {result['llm_verdict']}")
        
        if result['llm_analysis']['success']:
            print(f"  LLM Analysis:")
            analysis = result['llm_analysis']['analysis']
            # 打印前300字符
            preview = analysis[:300] + "..." if len(analysis) > 300 else analysis
            print(f"    {preview}")
        else:
            print(f"  LLM Analysis: FAILED")
            print(f"    Error: {result['llm_analysis']['error']}")
    
    print("=" * 60)
    
    return enhanced_results


def batch_analyze_directory(directory, output_dir=None, enable_llm=False, 
                           api_key=None, base_url="https://api.deepseek.com/v1", 
                           model="deepseek-chat"):
    """
    批量分析目录中的所有APK文件
    
    Args:
        directory: APK文件目录
        output_dir: 输出目录
        enable_llm: 是否启用LLM分析
        api_key: API密钥
        base_url: API基础URL
        model: 模型名称
    
    Returns:
        批量分析结果汇总
    """
    # 查找所有APK文件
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
            # 运行检测
            detector = GhostWindowSlicingDetector(str(apk_file))
            detector.run()
            
            # 保存基础报告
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
            
            # LLM分析（如果启用）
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
    
    # 生成汇总报告
    summary = generate_summary_report(all_results, batch_duration, output_dir or directory)
    
    return summary


def generate_summary_report(all_results, batch_duration, output_dir):
    """
    生成批量分析的汇总报告
    
    Args:
        all_results: 所有APK的分析结果
        batch_duration: 批量分析总耗时
        output_dir: 输出目录
    
    Returns:
        汇总报告数据
    """
    print("\n" + "=" * 80)
    print("BATCH ANALYSIS SUMMARY REPORT")
    print("=" * 80)
    
    successful = sum(1 for r in all_results if r['status'] == 'success')
    failed = sum(1 for r in all_results if r['status'] == 'error')
    total_findings = sum(r.get('total_findings', 0) for r in all_results)
    
    # 分类统计
    vulnerabilities = []  # 真实漏洞 (LLM判断为YES)
    false_positives = []  # 误报 (LLM判断为NO)
    uncertain = []        # 不确定 (LLM判断为UNCERTAIN)
    not_analyzed = []     # 未分析 (没有LLM分析)
    
    for apk_result in all_results:
        if apk_result['status'] != 'success':
            continue
        
        apk_name = apk_result['apk_name']
        
        if not apk_result.get('llm_analyzed') or not apk_result.get('llm_results'):
            # 没有LLM分析
            if apk_result['total_findings'] > 0:
                not_analyzed.append({
                    'apk': apk_name,
                    'findings': apk_result['findings']
                })
        else:
            # 有LLM分析
            for finding in apk_result['llm_results']:
                verdict = finding.get('llm_verdict', 'UNKNOWN')
                original = finding['original_detection']
                
                finding_info = {
                    'apk': apk_name,
                    'class': original['class'],
                    'method': original['method'],
                    'original_confidence': original['confidence'],
                    'reason': original['reason'],
                    'llm_verdict': verdict,
                    'llm_confidence': finding.get('llm_confidence'),
                    'llm_reasoning': finding.get('llm_reasoning')
                }
                
                if verdict == 'YES':
                    vulnerabilities.append(finding_info)
                elif verdict == 'NO':
                    false_positives.append(finding_info)
                elif verdict == 'UNCERTAIN':
                    uncertain.append(finding_info)
                else:
                    not_analyzed.append({
                        'apk': apk_name,
                        'findings': [original]
                    })
    
    # 打印统计
    print(f"\nTotal APKs: {len(all_results)}")
    print(f"  Successful: {successful}")
    print(f"  Failed: {failed}")
    print(f"  Total Findings: {total_findings}")
    print(f"\nLLM Analysis Results:")
    print(f"  ✓ Real Vulnerabilities (YES): {len(vulnerabilities)}")
    print(f"  ✗ False Positives (NO): {len(false_positives)}")
    print(f"  ? Uncertain: {len(uncertain)}")
    print(f"  - Not Analyzed: {len(not_analyzed)}")
    
    # 详细列表
    if vulnerabilities:
        print("\n" + "=" * 80)
        print("REAL VULNERABILITIES (LLM Confirmed)")
        print("=" * 80)
        for idx, vuln in enumerate(vulnerabilities, 1):
            print(f"\n[{idx}] {vuln['apk']}")
            print(f"    Class: {vuln['class']}")
            print(f"    Method: {vuln['method']}")
            print(f"    Original Confidence: {vuln['original_confidence']}")
            print(f"    LLM Confidence: {vuln.get('llm_confidence', 'N/A')}")
            if vuln.get('llm_reasoning'):
                print(f"    Reasoning: {vuln['llm_reasoning'][:150]}...")
    
    if false_positives:
        print("\n" + "=" * 80)
        print("FALSE POSITIVES (LLM Rejected)")
        print("=" * 80)
        for idx, fp in enumerate(false_positives, 1):
            print(f"\n[{idx}] {fp['apk']}")
            print(f"    Class: {fp['class']}")
            print(f"    Method: {fp['method']}")
            print(f"    Original Confidence: {fp['original_confidence']}")
            if fp.get('llm_reasoning'):
                print(f"    Reasoning: {fp['llm_reasoning'][:150]}...")
    
    if uncertain:
        print("\n" + "=" * 80)
        print("UNCERTAIN CASES (Need Manual Review)")
        print("=" * 80)
        for idx, unc in enumerate(uncertain, 1):
            print(f"\n[{idx}] {unc['apk']}")
            print(f"    Class: {unc['class']}")
            print(f"    Method: {unc['method']}")
            print(f"    Original Confidence: {unc['original_confidence']}")
    
    # 生成JSON报告
    summary = {
        'analysis_type': 'batch',
        'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
        'total_apks': len(all_results),
        'successful': successful,
        'failed': failed,
        'total_findings': total_findings,
        'timing': {
            'total_seconds': round(batch_duration, 2),
            'average_per_apk': round(batch_duration / len(all_results), 2) if all_results else 0
        },
        'classification': {
            'real_vulnerabilities': len(vulnerabilities),
            'false_positives': len(false_positives),
            'uncertain': len(uncertain),
            'not_analyzed': len(not_analyzed)
        },
        'vulnerabilities': vulnerabilities,
        'false_positives': false_positives,
        'uncertain': uncertain,
        'not_analyzed': not_analyzed,
        'all_results': all_results
    }
    
    # 保存汇总报告
    summary_file = os.path.join(output_dir, 'ghostwindow_batch_summary.json')
    with open(summary_file, 'w', encoding='utf-8') as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    
    print("\n" + "=" * 80)
    print(f"Total Analysis Time: {batch_duration:.2f}s")
    print(f"Average Time per APK: {batch_duration/len(all_results):.2f}s")
    print(f"\nSummary report saved to: {summary_file}")
    print("=" * 80)
    
    return summary


def main():
    if len(sys.argv) < 2:
        print("Usage: python detect_ghost_window_slicing.py <apk_file_or_directory> [options]")
        print("\nOptions:")
        print("  --batch                  Batch mode: process directory of APKs")
        print("  --output <dir>           Output directory for reports")
        print("  --llm                    Enable LLM analysis")
        print("  --api-key <key>          OpenAI API Key (or set OPENAI_API_KEY env var)")
        print("  --base-url <url>         API base URL (default: https://api.deepseek.com/v1)")
        print("  --model <model>          Model name (default: deepseek-chat)")
        print("\nExamples:")
        print("  # Single APK detection")
        print("  python detect_ghost_window_slicing.py app.apk")
        print("\n  # Single APK with LLM analysis")
        print("  export OPENAI_API_KEY='sk-...'")
        print("  python detect_ghost_window_slicing.py app.apk --llm")
        print("\n  # Batch analysis with LLM")
        print("  python detect_ghost_window_slicing.py /path/to/apks --batch --llm --output ./reports")
        print("\n  # Custom API endpoint")
        print("  python detect_ghost_window_slicing.py app.apk --llm --api-key sk-... --base-url https://api.deepseek.com/v1")
        sys.exit(1)
    
    path = sys.argv[1]
    
    # 解析参数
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
            print(f"Error: {path} is not a directory (use --batch for directory processing)")
            sys.exit(1)
        
        if enable_llm and not api_key:
            print("\nError: LLM analysis enabled but no API key provided.")
            print("Please set OPENAI_API_KEY environment variable or use --api-key option.")
            sys.exit(1)
        
        if enable_llm and not HAS_REQUESTS:
            print("\nError: requests module not installed.")
            print("Install with: pip install requests")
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
    
    # 单文件模式
    apk_path = path
    
    # 运行检测
    detector = GhostWindowSlicingDetector(apk_path)
    detector.run()
    detector.print_report()
    detector.save_report(output_dir)
    
    # 如果有发现，展示第一个 LLM 提示
    if detector.code_slices:
        print("\n" + "=" * 60)
        print("SAMPLE LLM ANALYSIS PROMPT (Finding #1)")
        print("=" * 60)
        print(detector.get_llm_analysis_prompt(0))
    
    # LLM 分析（如果启用）
    if enable_llm:
        if not api_key:
            print("\nError: LLM analysis enabled but no API key provided.")
            print("Please set OPENAI_API_KEY environment variable or use --api-key option.")
            sys.exit(1)
        
        if not HAS_REQUESTS:
            print("\nError: requests module not installed.")
            print("Install with: pip install requests")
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

"""
GhostIPC Vulnerability Detector with Backward Slicing

漏洞模式检测：
1. PictureInPictureParams.Builder 对象创建
2. Builder.setTitle(CharSequence) - CharSequence 为 508-1016KB UTF-8
3. param = Builder.build()
4. setPictureInPictureParams(param)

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
    
    def find_pip_builder_chain(self, method):
        """
        在方法中查找 PictureInPictureParams.Builder 调用链和其他注入点
        返回: {
            'has_builder': bool,
            'has_setTitle': bool,
            'has_setSubtitle': bool,
            'has_setActions': bool,  # custom action titles
            'has_taskDescription': bool,  # setTaskDescription()
            'has_build': bool,
            'has_setPiPParams': bool,
            'setTitle_arg_source': str,  # setTitle参数来源描述
            'instructions': [],  # 相关指令列表
        }
        """
        result = {
            'has_builder': False,
            'has_setTitle': False,
            'has_setSubtitle': False,
            'has_setActions': False,
            'has_taskDescription': False,
            'has_taskDescription_builder': False,
            'has_build': False,
            'has_setPiPParams': False,
            'has_enterPiP': False,
            'setTitle_instructions': [],
            'setSubtitle_instructions': [],
            'setActions_instructions': [],
            'taskDescription_instructions': [],
            'all_related_instructions': [],
            'string_construction': [],
            'estimated_string_size': 0
        }
        
        if not method.get_code():
            return result
        
        instructions = list(method.get_instructions())
        
        # 跟踪寄存器使用
        register_sources = {}  # register -> source instruction
        string_builders = set()  # 记录 StringBuilder 对象的寄存器
        
        for idx, ins in enumerate(instructions):
            ins_name = ins.get_name()
            output = ins.get_output()
            output_lower = output.lower()
            
            # 检测 PictureInPictureParams.Builder 构造和 TaskDescription 构造
            if ins_name.startswith('new-instance'):
                if 'pictureinpictureparams$builder' in output_lower:
                    result['has_builder'] = True
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'builder_create'
                    })
                elif 'taskdescription' in output_lower and 'activitymanager' in output_lower:
                    # ActivityManager.TaskDescription 构造
                    result['has_taskDescription_builder'] = True
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'taskdescription_create'
                    })
                elif 'stringbuilder' in output_lower or 'stringbuffer' in output_lower:
                    # 记录 StringBuilder 实例
                    result['string_construction'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'stringbuilder_create'
                    })
            
            # 检测方法调用
            if ins_name.startswith('invoke'):
                # setTitle 调用 (PictureInPictureParams)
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
                
                # setSubtitle 调用 (PictureInPictureParams)
                if 'setsubtitle' in output_lower and 'pictureinpictureparams' in output_lower:
                    result['has_setSubtitle'] = True
                    result['setSubtitle_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'setSubtitle_call'
                    })
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'setSubtitle_call'
                    })
                
                # setActions 调用 (PictureInPictureParams - custom action titles)
                if 'setactions' in output_lower and 'pictureinpictureparams' in output_lower:
                    result['has_setActions'] = True
                    result['setActions_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'setActions_call'
                    })
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'setActions_call'
                    })
                
                # setTaskDescription 调用 (ActivityManager.TaskDescription)
                if 'settaskdescription' in output_lower:
                    result['has_taskDescription'] = True
                    result['taskDescription_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'setTaskDescription_call'
                    })
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'setTaskDescription_call'
                    })
                
                # build() 调用
                if 'build' in output_lower and 'pictureinpictureparams' in output_lower:
                    result['has_build'] = True
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'build_call'
                    })
                
                # setPictureInPictureParams 调用
                if 'setpictureinpictureparams' in output_lower:
                    result['has_setPiPParams'] = True
                    result['all_related_instructions'].append({
                        'index': idx,
                        'instruction': f"{ins_name} {output}",
                        'type': 'setPiPParams_call'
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


class GhostIPCSlicingDetector:
    """使用代码切片的 GhostIPC 漏洞检测器"""
    
    # 漏洞阈值：508KB - 1016KB UTF-8
    MIN_STRING_SIZE = 508 * 1024  # 508KB
    MAX_STRING_SIZE = 1016 * 1024  # 1016KB
    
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
        
    def _get_class_methods(self, class_name):
        """获取类及其内部类的所有方法"""
        methods = []
        for dex in self.d:
            for cls in dex.get_classes():
                name = cls.get_name()
                # 匹配主类和内部类
                if name == class_name or name.startswith(class_name.rstrip(';') + '$'):
                    for method in cls.get_methods():
                        methods.append(method)
        return methods
    
    def _analyze_method_for_pip_pattern(self, method):
        """
        分析单个方法是否包含完整的 PiP 漏洞模式或 TaskDescription 注入模式
        """
        chain = self.slicer.find_pip_builder_chain(method)
        
        # 模式 1: PictureInPictureParams 注入
        has_pip_pattern = False
        if chain['has_builder']:
            # 至少需要一个注入点 (setTitle, setSubtitle, setActions) 和 (setPiPParams 或 enterPiP)
            has_injection_point = (chain['has_setTitle'] or 
                                  chain['has_setSubtitle'] or 
                                  chain['has_setActions'])
            has_pip_trigger = chain['has_setPiPParams'] or chain['has_enterPiP']
            has_pip_pattern = has_injection_point and has_pip_trigger
        
        # 模式 2: TaskDescription 注入
        has_taskdesc_pattern = chain['has_taskDescription']
        
        # 至少满足一个模式
        if not (has_pip_pattern or has_taskdesc_pattern):
            return None
        
        # 标记检测到的漏洞类型
        chain['vulnerability_type'] = []
        if has_pip_pattern:
            chain['vulnerability_type'].append('PictureInPictureParams')
        if has_taskdesc_pattern:
            chain['vulnerability_type'].append('TaskDescription')
        
        return chain
    
    def _extract_code_slice(self, method, chain_info, include_callee_methods=True):
        """
        从方法中提取与漏洞相关的代码切片
        
        Args:
            method: 目标方法
            chain_info: 调用链信息
            include_callee_methods: 是否包含被调用方法的代码（用于跨方法追踪）
        
        返回包含以下内容的切片：
        1. 主方法的完整字节码
        2. 被调用方法（涉及字符串构造）的字节码（如果 include_callee_methods=True）
        """
        slice_info = {
            'method_name': method.full_name if hasattr(method, 'full_name') else str(method),
            'class_name': method.class_name if hasattr(method, 'class_name') else 'Unknown',
            'chain_info': chain_info,
            'bytecode': [],
            'related_methods': [],  # 新增：追踪的相关方法
            'summary': ''
        }
        
        # 获取完整的字节码
        if method.get_code():
            instructions = list(method.get_instructions())
            for idx, ins in enumerate(instructions):
                slice_info['bytecode'].append({
                    'index': idx,
                    'instruction': f"{ins.get_name()} {ins.get_output()}",
                    'is_key_instruction': self._is_key_instruction(ins, chain_info)
                })
        
        # 如果启用跨方法追踪，获取被调用方法的字节码
        if include_callee_methods:
            slice_info['related_methods'] = self._extract_related_methods(method, chain_info)
        
        # 生成摘要
        summary_parts = []
        
        # 检测到的漏洞类型
        if 'vulnerability_type' in chain_info and chain_info['vulnerability_type']:
            vuln_types = ', '.join(chain_info['vulnerability_type'])
            summary_parts.append(f"Vulnerability Type: {vuln_types}")
        
        # PictureInPictureParams 相关
        if chain_info['has_builder']:
            summary_parts.append("Creates PictureInPictureParams.Builder")
        if chain_info['has_setTitle']:
            summary_parts.append("Calls setTitle()")
        if chain_info['has_setSubtitle']:
            summary_parts.append("Calls setSubtitle()")
        if chain_info['has_setActions']:
            summary_parts.append("Calls setActions() [custom action titles]")
        if chain_info['has_build']:
            summary_parts.append("Calls build()")
        if chain_info['has_setPiPParams']:
            summary_parts.append("Calls setPictureInPictureParams()")
        if chain_info['has_enterPiP']:
            summary_parts.append("Calls enterPictureInPictureMode()")
        
        # TaskDescription 相关
        if chain_info['has_taskDescription']:
            summary_parts.append("Calls setTaskDescription() [ActivityManager.TaskDescription]")
        if chain_info['has_taskDescription_builder']:
            summary_parts.append("Creates TaskDescription object")
        
        # 字符串构造
        if chain_info['string_construction']:
            summary_parts.append(f"String construction detected ({len(chain_info['string_construction'])} operations)")
        if chain_info['estimated_string_size'] > 0:
            size_kb = chain_info['estimated_string_size'] / 1024
            summary_parts.append(f"Estimated string size: {size_kb:.1f}KB")
        if slice_info['related_methods']:
            summary_parts.append(f"Cross-method tracing: {len(slice_info['related_methods'])} related methods")
        
        slice_info['summary'] = "; ".join(summary_parts)
        
        return slice_info
    
    def _is_key_instruction(self, ins, chain_info):
        """判断指令是否是关键的（PiP相关或字符串构造）"""
        output_lower = ins.get_output().lower()
        ins_name = ins.get_name()
        
        key_patterns = [
            'pictureinpictureparams',
            'settitle',
            'stringbuilder',
            'stringbuffer',
            'append',
            'tostring'
        ]
        
        return any(pattern in output_lower for pattern in key_patterns) or \
               (ins_name in ['const-string', 'const-string/jumbo'])
    
    def _extract_related_methods(self, method, chain_info, max_depth=3):
        """
        递归向后追踪被调用的方法，获取参数来源
        支持多层嵌套调用（如 A -> B -> C -> D）
        
        Args:
            method: 目标方法
            chain_info: 调用链信息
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
                
                # 只追踪与字符串构造相关的调用（避免追踪无关的方法）
                if not any(pattern in output_lower for pattern in 
                          ['string', 'builder', 'append', 'char', 'construct', 'build']):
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
                        method_bytecode = []
                        for m_idx, m_ins in enumerate(target_method.get_instructions()):
                            method_bytecode.append({
                                'index': m_idx,
                                'instruction': f"{m_ins.get_name()} {m_ins.get_output()}",
                                'is_key': self._is_key_instruction(m_ins, chain_info)
                            })
                        
                        related_methods.append({
                            'class': class_name,
                            'method': method_name,
                            'descriptor': descriptor,
                            'call_site_index': idx,
                            'parent_method': method_sig,
                            'depth': current_depth + 1,  # 记录深度
                            'bytecode': method_bytecode,
                            'purpose': self._infer_method_purpose(output_lower),
                            'has_loop': self._detect_loop_in_method(target_method)
                        })
                        
                        # 递归追踪这个方法的调用
                        _recursive_trace(target_method, current_depth + 1, idx)
                except:
                    pass
        
        # 开始递归追踪
        _recursive_trace(method, current_depth=0)
        
        # 按深度和调用顺序排序
        related_methods.sort(key=lambda x: (x['depth'], x['call_site_index']))
        
        return related_methods
    
    def _infer_method_purpose(self, output_lower):
        """推断方法的目的"""
        if 'append' in output_lower:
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
            # 简单的循环检测：查找 if-* 跳转指令
            loop_patterns = 0
            for ins in instructions:
                ins_name = ins.get_name()
                if ins_name.startswith('if-'):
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
                            if method.name == method_name:
                                return method
        except:
            pass
        
        return None
    
    def _check_string_size_vulnerability(self, chain_info):
        """
        检查字符串大小是否在漏洞范围内
        返回: (is_vulnerable, confidence, reason)
        """
        estimated_size = chain_info['estimated_string_size']
        has_string_construction = len(chain_info['string_construction']) > 0
        vuln_types = chain_info.get('vulnerability_type', [])
        
        # 如果有直接的大字符串常量
        if estimated_size >= self.MIN_STRING_SIZE and estimated_size <= self.MAX_STRING_SIZE:
            return (True, 'HIGH', f'Direct large string constant: {estimated_size/1024:.1f}KB in {vuln_types}')
        
        # 如果有字符串构造（可能是循环构造）
        if has_string_construction:
            # 检查是否有循环 append 模式
            append_count = sum(1 for op in chain_info['string_construction'] if op['type'] == 'append_call')
            
            if append_count > 5:
                return (True, 'MEDIUM', f'Loop-based string construction detected ({append_count} appends) in {vuln_types}')
            
            if estimated_size >= self.PRELIMINARY_THRESHOLD:
                return (True, 'MEDIUM', f'String construction with size {estimated_size/1024:.1f}KB in {vuln_types}')
        
        # PictureInPictureParams 模式：任意注入点 + PiP 触发
        has_pip_injection = (chain_info['has_setTitle'] or 
                            chain_info['has_setSubtitle'] or 
                            chain_info['has_setActions'])
        has_pip_trigger = chain_info['has_setPiPParams'] or chain_info['has_enterPiP']
        
        if has_pip_injection and has_pip_trigger:
            injection_points = []
            if chain_info['has_setTitle']:
                injection_points.append('setTitle')
            if chain_info['has_setSubtitle']:
                injection_points.append('setSubtitle')
            if chain_info['has_setActions']:
                injection_points.append('setActions')
            return (True, 'LOW', f'Complete PiP call chain detected with injection points: {", ".join(injection_points)}')
        
        # TaskDescription 模式
        if chain_info['has_taskDescription']:
            return (True, 'LOW', 'TaskDescription.setTaskDescription() detected, label field may be exploitable')
        
        return (False, None, None)
    
    def run(self):
        """运行检测"""
        logger.info("Starting GhostIPC detection with slicing...")
        
        # 遍历所有DEX文件中的类
        for dex in self.d:
            for cls in dex.get_classes():
                class_name = cls.get_name()
                
                for method in cls.get_methods():
                    chain_info = self._analyze_method_for_pip_pattern(method)
                    
                    if chain_info is None:
                        continue
                    
                    # 检查是否满足漏洞条件
                    is_vulnerable, confidence, reason = self._check_string_size_vulnerability(chain_info)
                    
                    if is_vulnerable:
                        # 提取代码切片
                        code_slice = self._extract_code_slice(method, chain_info)
                        
                        result = {
                            'class': class_name,
                            'method': method.name if hasattr(method, 'name') else str(method),
                            'confidence': confidence,
                            'reason': reason,
                            'vulnerability_type': chain_info.get('vulnerability_type', []),
                            'chain_info': {
                                'has_builder': chain_info['has_builder'],
                                'has_setTitle': chain_info['has_setTitle'],
                                'has_setSubtitle': chain_info['has_setSubtitle'],
                                'has_setActions': chain_info['has_setActions'],
                                'has_taskDescription': chain_info['has_taskDescription'],
                                'has_taskDescription_builder': chain_info['has_taskDescription_builder'],
                                'has_build': chain_info['has_build'],
                                'has_setPiPParams': chain_info['has_setPiPParams'],
                                'has_enterPiP': chain_info['has_enterPiP'],
                                'estimated_string_size': chain_info['estimated_string_size'],
                                'string_construction_ops': len(chain_info['string_construction'])
                            }
                        }
                        
                        self.results.append(result)
                        self.code_slices.append(code_slice)
                        
                        logger.info(f"[!] Potential GhostIPC found in {class_name}->{method.name}")
        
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
        
        prompt = f"""请分析以下 Android 字节码切片，判断是否存在 GhostIPC 漏洞。

## 漏洞模式
GhostIPC 漏洞可通过以下多种方式触发：

### 模式 1: PictureInPictureParams 注入
1. 创建 PictureInPictureParams.Builder 对象
2. 注入大字符串（508-1016KB UTF-8）到以下任一字段：
   - Builder.setTitle(CharSequence) - title 字段
   - Builder.setSubtitle(CharSequence) - subtitle 字段
   - Builder.setActions(List<RemoteAction>) - custom action titles
3. 调用 Builder.build() 生成参数
4. 调用 setPictureInPictureParams(param) 或 enterPictureInPictureMode(param)

### 模式 2: TaskDescription 注入
1. 创建 ActivityManager.TaskDescription 对象，构造函数传入大字符串作为 label
2. 调用 Activity.setTaskDescription(TaskDescription) 设置任务描述
3. 大字符串序列化到 Layer 属性，触发漏洞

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

## 相关指令标注
"""
        # 添加关键指令
        chain = code_slice['chain_info']
        if chain['all_related_instructions']:
            prompt += "### PiP 调用链:\n"
            for ins in chain['all_related_instructions']:
                prompt += f"- [{ins['type']}] {ins['instruction']}\n"
        
        if chain['string_construction']:
            prompt += "\n### 字符串构造:\n"
            for ins in chain['string_construction']:
                prompt += f"- [{ins['type']}] {ins['instruction']}\n"
        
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

### 第一步：追踪字符串来源
1. 从 setTitle() 的参数寄存器开始
2. 向后追踪到该寄存器的定义
3. 如果是外部方法调用的返回值，查看相应的被调用方法

### 第二步：估算字符串大小
- **直接大字符串**: 查找 const-string/jumbo 指令
- **循环构造**: 
  * 找到 const 常量（可能是循环次数）
  * 找到每次循环的 append 操作
  * 计算：每次大小 × 循环次数

### 第三步：综合判断
1. 这段代码是否构造了大字符串（508KB-1016KB）？
   - 检查所有层级的方法（从 depth #1 到 #N）
   - 如果有循环，计算最终大小
2. setTitle() 的参数是否最终来自这个大字符串？
   - 追踪参数的来源链
3. 整体判断：这是否是一个真正的 GhostIPC 漏洞？

## 说明
- 关键指令用 >>> 标记
- 深度 #0 = 主方法（包含 PiP 调用）
- 深度 #1 = 主方法直接调用的方法
- 深度 #2+ = 嵌套调用的方法
"""
        
        return prompt
    
    def print_report(self):
        """打印检测报告"""
        print("=" * 60)
        print(f"GhostIPC DETECTION REPORT (with Slicing): {self.apk_path}")
        print("=" * 60)
        
        if not self.results:
            print("\n[+] No GhostIPC vulnerabilities detected.")
        else:
            print(f"\n[!] Found {len(self.results)} potential GhostIPC vulnerabilities:\n")
            
            for i, result in enumerate(self.results):
                print(f"--- Finding #{i+1} ---")
                print(f"  Class: {result['class']}")
                print(f"  Method: {result['method']}")
                print(f"  Confidence: {result['confidence']}")
                print(f"  Reason: {result['reason']}")
                print(f"  Chain Info:")
                for k, v in result['chain_info'].items():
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
        
        # 保存主报告
        report_file = os.path.join(output_dir, f"{apk_name}_ghostipc_slicing_report.json")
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
        slices_file = os.path.join(output_dir, f"{apk_name}_code_slices.json")
        with open(slices_file, 'w', encoding='utf-8') as f:
            json.dump(self.code_slices, f, indent=2, ensure_ascii=False)
        
        logger.info(f"Code slices saved to {slices_file}")
        
        # 保存 LLM 分析提示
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
                        "content": "你是一个 Android 安全专家，擅长分析字节码和识别漏洞。请仔细分析提供的代码切片，判断是否存在 GhostIPC 漏洞。"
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
    
    # 优先检查开头100字符的中文表达
    first_100 = analysis_text[:100]
    if '存在' in first_100 and ('漏洞' in first_100 or 'ghostipc' in first_100.lower()):
        if '不存在' not in first_100:
            return ('YES', 'HIGH', analysis_text[:200])
    
    if '不存在' in first_100 and '漏洞' in first_100:
        return ('NO', None, analysis_text[:200])
    
    # 检查"我判断"等明确表达
    if '我判断' in analysis_text[:150]:
        check_text = analysis_text[:150]
        if '存在' in check_text and ('漏洞' in check_text or 'ghostipc' in check_text.lower()):
            if '不存在' not in check_text:
                return ('YES', 'HIGH', analysis_text[:200])
    
    # 检查明确标记行
    lines = analysis_text.split('\n')
    for i, line in enumerate(lines):
        line_lower = line.lower()
        
        if '漏洞存在性' in line or 'vulnerability' in line_lower or '漏洞判断' in line:
            check_lines = [line] + (lines[i+1:i+3] if i+1 < len(lines) else [])
            for check_line in check_lines:
                check_lower = check_line.lower()
                if 'yes' in check_lower or '是' in check_line or '存在' in check_line:
                    if 'no' not in check_lower and '不' not in check_line:
                        return ('YES', None, analysis_text[:200])
                if 'no' in check_lower or '否' in check_line or '不存在' in check_line:
                    return ('NO', None, analysis_text[:200])
                if 'uncertain' in check_lower or '不确定' in check_line:
                    return ('UNCERTAIN', None, analysis_text[:200])
    
    # 全文关键词扫描（确认上下文）
    positive_patterns = [
        '存在 ghostipc 漏洞',
        '存在漏洞',
        '确实存在',
        'vulnerable',
        'is vulnerable',
        'vulnerability exists'
    ]
    
    for pattern in positive_patterns:
        if pattern in text_lower:
            idx = text_lower.find(pattern)
            context = text_lower[max(0, idx-30):idx]
            if '不' not in context and 'no' not in context and 'not' not in context:
                return ('YES', None, analysis_text[:200])
    
    # 否定表达
    if any(w in text_lower for w in ['不存在', '没有漏洞', 'no vulnerability', 'not vulnerable', 'false positive']):
        return ('NO', None, analysis_text[:200])
    
    # 不确定
    if any(w in text_lower for w in ['uncertain', '不确定', 'unknown']):
        return ('UNCERTAIN', None, analysis_text[:200])
    
    return ('UNCERTAIN', None, analysis_text[:200])


def analyze_apk_with_llm(detector, api_key, base_url="https://api.deepseek.com/v1", 
                         model="deepseek-chat", output_dir=None):
    """
    使用 LLM 分析 APK 检测结果
    
    Args:
        detector: GhostIPCSlicingDetector 实例（已运行过 run()）
        api_key: OpenAI API Key
        base_url: API 基础 URL
        model: 使用的模型
        output_dir: 输出目录
    
    Returns:
        LLM 分析结果（包含 verdict）
    """
    if not detector.code_slices:
        logger.info("No code slices to analyze")
        return []

    logger.info(f"Starting LLM analysis with model {model}...")
    logger.info(f"Total slices to analyze: {len(detector.code_slices)}")

    analyzer = LLMAnalyzer(api_key, base_url, model)

    prompts = []
    for i in range(len(detector.code_slices)):
        prompt = detector.get_llm_analysis_prompt(i)
        if prompt:
            prompts.append(prompt)

    def progress_callback(current, total):
        logger.info(f"Analyzing slice {current}/{total}...")

    llm_results = analyzer.batch_analyze(prompts, progress_callback)

    enhanced_results = []
    for i, (original_result, llm_result) in enumerate(zip(detector.results, llm_results)):
        verdict, llm_confidence, reasoning = parse_llm_verdict(
            llm_result.get('analysis') if llm_result.get('success') else None
        )

        enhanced = {
            'finding_index': i + 1,
            'original_detection': original_result,
            'llm_analysis': llm_result,
            'llm_verdict': verdict,
            'llm_confidence': llm_confidence,
            'llm_reasoning': reasoning
        }
        enhanced_results.append(enhanced)

    if output_dir is None:
        output_dir = os.path.dirname(detector.apk_path)

    apk_name = os.path.basename(detector.apk_path).replace('.apk', '')
    llm_report_file = os.path.join(output_dir, f"{apk_name}_llm_analysis.json")

    with open(llm_report_file, 'w', encoding='utf-8') as f:
        json.dump(enhanced_results, f, indent=2, ensure_ascii=False)

    logger.info(f"LLM analysis report saved to {llm_report_file}")

    print("\n" + "=" * 60)
    print("LLM ANALYSIS SUMMARY")
    print("=" * 60)

    successful = sum(1 for r in llm_results if r['success'])
    failed = sum(1 for r in llm_results if not r['success'])

    verdicts = {
        'YES': sum(1 for r in enhanced_results if r['llm_verdict'] == 'YES'),
        'NO': sum(1 for r in enhanced_results if r['llm_verdict'] == 'NO'),
        'UNCERTAIN': sum(1 for r in enhanced_results if r['llm_verdict'] == 'UNCERTAIN'),
        'UNKNOWN': sum(1 for r in enhanced_results if r['llm_verdict'] == 'UNKNOWN')
    }

    print(f"Total analyzed: {len(llm_results)}")
    print(f"Successful: {successful}")
    print(f"Failed: {failed}")
    print("\nLLM Verdicts:")
    print(f"  ✓ Real Vulnerabilities (YES): {verdicts['YES']}")
    print(f"  ✗ False Positives (NO): {verdicts['NO']}")
    print(f"  ? Uncertain: {verdicts['UNCERTAIN']}")
    print(f"  - Unknown: {verdicts['UNKNOWN']}")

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
    """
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
            detector = GhostIPCSlicingDetector(str(apk_file))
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
    """
    生成批量分析的汇总报告
    """
    print("\n" + "=" * 80)
    print("BATCH ANALYSIS SUMMARY REPORT")
    print("=" * 80)

    successful = sum(1 for r in all_results if r['status'] == 'success')
    failed = sum(1 for r in all_results if r['status'] == 'error')
    total_findings = sum(r.get('total_findings', 0) for r in all_results)

    vulnerabilities = []
    false_positives = []
    uncertain = []
    not_analyzed = []

    for apk_result in all_results:
        if apk_result['status'] != 'success':
            continue

        apk_name = apk_result['apk_name']

        if not apk_result.get('llm_analyzed') or not apk_result.get('llm_results'):
            if apk_result['total_findings'] > 0:
                not_analyzed.append({
                    'apk': apk_name,
                    'findings': apk_result['findings']
                })
        else:
            for finding in apk_result['llm_results']:
                verdict = finding.get('llm_verdict', 'UNKNOWN')
                original = finding['original_detection']

                info = {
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
                    vulnerabilities.append(info)
                elif verdict == 'NO':
                    false_positives.append(info)
                elif verdict == 'UNCERTAIN':
                    uncertain.append(info)
                else:
                    not_analyzed.append({'apk': apk_name, 'findings': [original]})

    print(f"\nTotal APKs: {len(all_results)}")
    print(f"  Successful: {successful}")
    print(f"  Failed: {failed}")
    print(f"  Total Findings: {total_findings}")
    print(f"\nLLM Analysis Results:")
    print(f"  ✓ Real Vulnerabilities (YES): {len(vulnerabilities)}")
    print(f"  ✗ False Positives (NO): {len(false_positives)}")
    print(f"  ? Uncertain: {len(uncertain)}")
    print(f"  - Not Analyzed: {len(not_analyzed)}")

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

    summary_file = os.path.join(output_dir, 'ghostipc_batch_summary.json')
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
        print("Usage: python detect_ghost_ipc_slicing.py <apk_file_or_directory> [options]")
        print("\nOptions:")
        print("  --batch                  Batch mode: process directory of APKs")
        print("  --output <dir>           Output directory for reports")
        print("  --llm                    Enable LLM analysis")
        print("  --api-key <key>          OpenAI API Key (or set OPENAI_API_KEY env var)")
        print("  --base-url <url>         API base URL (default: https://api.deepseek.com/v1)")
        print("  --model <model>          Model name (default: deepseek-chat)")
        print("\nExamples:")
        print("  # Single APK detection")
        print("  python detect_ghost_ipc_slicing.py app.apk")
        print("\n  # Single APK with LLM analysis")
        print("  export OPENAI_API_KEY='sk-...'")
        print("  python detect_ghost_ipc_slicing.py app.apk --llm")
        print("\n  # Batch analysis with LLM")
        print("  python detect_ghost_ipc_slicing.py /path/to/apks --batch --llm --output ./reports")
        print("\n  # Custom API endpoint")
        print("  python detect_ghost_ipc_slicing.py app.apk --llm --api-key sk-... --base-url https://api.deepseek.com/v1")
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

    # 单APK模式
    apk_path = path

    detector = GhostIPCSlicingDetector(apk_path)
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

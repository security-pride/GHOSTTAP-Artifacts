#!/usr/bin/env python3
"""
Unified Ghost Vulnerability Detector - Multi-threaded Detection

检测四种 Ghost 漏洞：
1. GhostIPC - PiP Builder + setTitle (508-1016KB)
2. GhostARIS - Window Flags + Alpha + Animation
3. GhostTrust - Window Animation + PiP + setTitle (508-1016KB)
4. GhostWindow - Window.setTitle (254-508KB) + Flags

支持多线程并发检测和批量 LLM 分析
"""

import sys
import os
import json
import time
import logging
import tempfile
import shutil
import subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor, as_completed
from threading import Lock
import multiprocessing
import importlib.util

from androguard.misc import AnalyzeAPK

# 导入检测器模块
def import_detector_module(module_name, file_path):
    """动态导入检测器模块"""
    try:
        spec = importlib.util.spec_from_file_location(module_name, file_path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module  # 注册到 sys.modules
        spec.loader.exec_module(module)
        return module
    except Exception as e:
        logger.error(f"Failed to import {module_name}: {e}")
        import traceback
        traceback.print_exc()
        return None

# 设置日志
logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)

# 抑制 androguard 的内部解码报错（通常不影响分析）
logging.getLogger("androguard").setLevel(logging.CRITICAL)
logging.getLogger("androguard.core.dex").setLevel(logging.CRITICAL)

# 默认未合并目录和合并工具
DEFAULT_UNMERGED_DIR = "/mnt/hd1/GplayApps/Unmerged_20251228"
DEFAULT_MERGER_JAR = os.path.join(os.path.dirname(__file__), "merger_plus_analyzer", "APKEditor-1.4.1.jar")


def merge_single_split_app(split_folder, output_apk, jar_path=None):
    """Merge a single split APK folder into an APK file."""
    jar_to_use = os.path.abspath(jar_path or DEFAULT_MERGER_JAR)
    merge_src = os.path.abspath(split_folder)
    
    if not os.path.isdir(merge_src):
        raise FileNotFoundError(f"Split folder not found: {merge_src}")
    
    if not os.path.isfile(jar_to_use):
        raise FileNotFoundError(f"APKEditor jar not found: {jar_to_use}")
    
    os.makedirs(os.path.dirname(output_apk), exist_ok=True)
    
    cmd = [
        "java",
        "-jar",
        jar_to_use,
        "m",
        "-i",
        merge_src,
        "-o",
        output_apk,
    ]
    
    logger.info("Merging %s -> %s", merge_src, output_apk)
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"Merge failed for {merge_src} (code {result.returncode}): {result.stderr.strip()}"
        )
    
    size_mb = os.path.getsize(output_apk) / (1024 * 1024)
    logger.info("Merged: %s (%.2f MB)", output_apk, size_mb)
    return output_apk

# 全局锁用于线程安全的输出
print_lock = Lock()


class UnifiedGhostDetector:
    """统一的 Ghost 漏洞检测器"""
    
    def __init__(self, apk_path, script_dir=None):
        self.apk_path = apk_path
        self.script_dir = script_dir or os.path.dirname(os.path.abspath(__file__))
        self.results = {
            'apk_path': apk_path,
            'apk_name': os.path.basename(apk_path),
            'detectors': {}
        }
        self.start_time = time.time()
        self.analysis_results = None  # 存储 androguard 解析结果 (a, d, dx)
        
        # 加载检测器模块
        self.detector_modules = {}
        self._load_detector_modules()
    
    def analyze_apk(self):
        """统一解析 APK，避免每个检测器重复解析"""
        if self.analysis_results:
            return self.analysis_results
        
        apk_name = os.path.basename(self.apk_path)
        apk_size = os.path.getsize(self.apk_path) / (1024 * 1024)  # MB
        print(f"📦 [{os.getpid()}] Analyzing: {apk_name} ({apk_size:.1f} MB)...", flush=True)
        
        try:
            start = time.time()
            # 执行一次解析
            self.analysis_results = AnalyzeAPK(self.apk_path)
            elapsed = time.time() - start
            print(f"✅ [{os.getpid()}] Analyzed: {apk_name} in {elapsed:.1f}s", flush=True)
            return self.analysis_results
        except Exception as e:
            print(f"❌ [{os.getpid()}] Failed to analyze {apk_name}: {e}", flush=True)
            raise e
    
    def _load_detector_modules(self):
        """加载四个检测器模块"""
        detectors = {
            'GhostIPC': 'detect_ghost_ipc_slicing.py',
            'GhostARIS': 'detect_ghost_aris_slicing.py',
            'GhostTrust': 'detect_ghost_trust_slicing.py',
            'GhostWindow': 'detect_ghost_window_slicing.py'
        }
        
        for name, filename in detectors.items():
            file_path = os.path.join(self.script_dir, filename)
            if os.path.exists(file_path):
                try:
                    module = import_detector_module(name, file_path)
                    if module:
                        self.detector_modules[name] = module
                        logger.info(f"Loaded detector: {name}")
                    else:
                        logger.error(f"Failed to load {name}: module is None")
                except Exception as e:
                    logger.error(f"Failed to load {name}: {e}")
                    import traceback
                    traceback.print_exc()
            else:
                logger.warning(f"Detector file not found: {filename}")
    
    def run_detector(self, detector_name):
        """运行单个检测器（线程安全）"""
        with print_lock:
            logger.info(f"[{detector_name}] Starting detection...")
        
        start_time = time.time()
        
        try:
            module = self.detector_modules.get(detector_name)
            if not module:
                raise Exception(f"Detector module {detector_name} not loaded")
            
            # 获取检测器类
            if detector_name == 'GhostIPC':
                DetectorClass = module.GhostIPCSlicingDetector
            elif detector_name == 'GhostARIS':
                DetectorClass = module.GhostARISSlicingDetector
            elif detector_name == 'GhostTrust':
                DetectorClass = module.GhostTrustSlicingDetector
            elif detector_name == 'GhostWindow':
                DetectorClass = module.GhostWindowSlicingDetector
            else:
                raise Exception(f"Unknown detector: {detector_name}")
            
            # 创建检测器实例并运行
            # 传入统一解析的结果，避免重复解析
            detector = DetectorClass(self.apk_path, analysis_results=self.analysis_results)
            findings = detector.run()
            
            duration = time.time() - start_time
            
            result = {
                'detector_name': detector_name,
                'status': 'success',
                'findings_count': len(findings),
                'findings': findings,
                'code_slices': detector.code_slices if hasattr(detector, 'code_slices') else [],
                'duration': round(duration, 2),
                'detector_instance': detector  # 保存实例用于后续LLM分析
            }
            
            with print_lock:
                logger.info(f"[{detector_name}] Complete: {len(findings)} findings in {duration:.2f}s")
            
            return result
            
        except Exception as e:
            duration = time.time() - start_time
            with print_lock:
                logger.error(f"[{detector_name}] Failed: {e}")
            
            return {
                'detector_name': detector_name,
                'status': 'error',
                'error': str(e),
                'duration': round(duration, 2)
            }
    
    def run_all_detectors(self, max_workers=4):
        """多线程运行所有检测器"""
        # 限制最大线程数不超过检测器数量，防止资源浪费
        actual_workers = min(max_workers, len(self.detector_modules))
        
        logger.info(f"\n{'='*70}")
        logger.info(f"Unified Ghost Detection - Multi-threaded")
        logger.info(f"APK: {self.apk_path}")
        logger.info(f"Detectors: {list(self.detector_modules.keys())}")
        logger.info(f"Max Workers: {actual_workers} (requested: {max_workers})")
        logger.info(f"{'='*70}\n")
        
        # 预先解析 APK (单次解析)
        try:
            self.analyze_apk()
        except Exception as e:
            logger.error(f"Aborting detection due to analysis failure: {e}")
            # 即使失败也设置 total_duration，避免后续 KeyError
            self.results['total_duration'] = round(time.time() - self.start_time, 2)
            self.results['detectors'] = {}
            return {}
        
        results = {}
        
        # 使用线程池并发执行
        with ThreadPoolExecutor(max_workers=actual_workers) as executor:
            # 提交所有检测任务
            future_to_detector = {
                executor.submit(self.run_detector, name): name
                for name in self.detector_modules.keys()
            }
            
            # 收集结果
            for future in as_completed(future_to_detector):
                detector_name = future_to_detector[future]
                try:
                    result = future.result()
                    results[detector_name] = result
                except Exception as e:
                    logger.error(f"[{detector_name}] Exception: {e}")
                    results[detector_name] = {
                        'detector_name': detector_name,
                        'status': 'error',
                        'error': str(e)
                    }
        
        self.results['detectors'] = results
        self.results['total_duration'] = round(time.time() - self.start_time, 2)
        
        return results
    
    def print_summary(self):
        """打印检测摘要"""
        print("\n" + "=" * 70)
        print("UNIFIED GHOST DETECTION SUMMARY")
        print("=" * 70)
        print(f"APK: {self.apk_path}")
        print(f"Total Duration: {self.results['total_duration']:.2f}s")
        print("=" * 70)
        
        total_findings = 0
        for detector_name, result in self.results['detectors'].items():
            status = result.get('status', 'unknown')
            if status == 'success':
                count = result.get('findings_count', 0)
                duration = result.get('duration', 0)
                total_findings += count
                print(f"\n[{detector_name}]")
                print(f"  Status: ✓ Success")
                print(f"  Findings: {count}")
                print(f"  Duration: {duration:.2f}s")
            else:
                error = result.get('error', 'Unknown error')
                print(f"\n[{detector_name}]")
                print(f"  Status: ✗ Failed")
                print(f"  Error: {error}")
        
        print("\n" + "=" * 70)
        print(f"Total Findings: {total_findings}")
        print("=" * 70)
    
    def save_report(self, output_dir=None):
        """保存统一报告"""
        if output_dir is None:
            output_dir = os.path.dirname(self.apk_path)
        
        os.makedirs(output_dir, exist_ok=True)
        
        apk_name = os.path.basename(self.apk_path).replace('.apk', '')
        
        # 保存主报告（不包含detector实例）
        report_file = os.path.join(output_dir, f"{apk_name}_unified_report.json")
        
        # 清理不能序列化的对象
        cleaned_results = {
            'apk_path': self.results.get('apk_path', self.apk_path),
            'apk_name': self.results.get('apk_name', apk_name),
            'total_duration': self.results.get('total_duration', 0),
            'detectors': {}
        }
        
        for name, result in self.results['detectors'].items():
            cleaned = dict(result)
            cleaned.pop('detector_instance', None)  # 移除检测器实例
            cleaned_results['detectors'][name] = cleaned
        
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(cleaned_results, f, indent=2, ensure_ascii=False)
        
        logger.info(f"\nUnified report saved to: {report_file}")
        
        return report_file
    
    def _normalize_llm_results(self, detector_name, llm_results):
        """
        统一LLM分析结果格式
        
        标准格式：
        {
            "detector_name": "xxx",
            "status": "success",
            "findings": [
                {
                    "finding_index": 1,
                    "class_name": "...",
                    "method_name": "...",
                    "original_detection": {...},  // 原始检测信息
                    "llm_analysis": "分析文本",   // LLM的分析结果
                    "llm_verdict": "YES|NO|UNCERTAIN|UNKNOWN",
                    "llm_confidence": "HIGH|MEDIUM|LOW|null"
                }
            ]
        }
        """
        if not isinstance(llm_results, list):
            return {"detector_name": detector_name, "status": "error", "findings": []}
        
        normalized_findings = []
        
        for idx, result in enumerate(llm_results, 1):
            finding = {
                "finding_index": idx,
                "class_name": None,
                "method_name": None,
                "original_detection": None,
                "llm_analysis": None,
                "llm_verdict": "UNKNOWN",
                "llm_confidence": None
            }
            
            # 处理不同检测器的格式差异
            if isinstance(result, dict):
                # 提取原始检测信息
                if 'original_detection' in result:
                    finding['original_detection'] = result['original_detection']
                    finding['class_name'] = result['original_detection'].get('class')
                    finding['method_name'] = result['original_detection'].get('method')
                elif 'class_name' in result:
                    finding['class_name'] = result['class_name']
                    finding['method_name'] = result.get('method_name')
                
                # 提取LLM分析
                if 'llm_analysis' in result:
                    if isinstance(result['llm_analysis'], dict):
                        # 格式1：{success: bool, analysis: str, error: str, ...}
                        if result['llm_analysis'].get('success'):
                            finding['llm_analysis'] = result['llm_analysis'].get('analysis', '')
                        else:
                            finding['llm_analysis'] = f"[Failed] {result['llm_analysis'].get('error', 'Unknown error')}"
                    else:
                        # 格式2：纯字符串
                        finding['llm_analysis'] = result['llm_analysis']
                
                # 提取verdict和confidence（规范化不同的格式）
                verdict = None
                if 'llm_verdict' in result:
                    verdict = result['llm_verdict']
                elif 'verdict' in result:
                    verdict = result['verdict']
                
                # 规范化verdict值
                if verdict:
                    verdict_str = str(verdict).upper()
                    # 将不同的verdict值映射到标准格式
                    if 'VULNERABLE' in verdict_str or 'YES' in verdict_str:
                        finding['llm_verdict'] = 'YES'
                    elif 'NO' in verdict_str or 'NOT VULNERABLE' in verdict_str or 'FALSE' in verdict_str:
                        finding['llm_verdict'] = 'NO'
                    elif 'UNCERTAIN' in verdict_str:
                        finding['llm_verdict'] = 'UNCERTAIN'
                    elif 'ERROR' in verdict_str or 'FAILED' in verdict_str:
                        finding['llm_verdict'] = 'ERROR'
                    else:
                        finding['llm_verdict'] = verdict_str if verdict_str else 'UNKNOWN'
                
                if 'llm_confidence' in result:
                    finding['llm_confidence'] = result['llm_confidence']
            
            normalized_findings.append(finding)
        
        return {
            "detector_name": detector_name,
            "status": "success",
            "findings": normalized_findings
        }
    
    def analyze_with_llm(self, api_key, base_url="https://api.deepseek.com/v1", 
                        model="deepseek-chat", output_dir=None, max_workers=2):
        """使用 LLM 分析所有检测结果（多线程）"""
        logger.info(f"\n{'='*70}")
        logger.info(f"Starting LLM Analysis - Multi-threaded")
        logger.info(f"Model: {model}")
        logger.info(f"Max Workers: {max_workers}")
        logger.info(f"{'='*70}\n")
        
        if output_dir is None:
            output_dir = os.path.dirname(self.apk_path)
        
        def analyze_detector(detector_name, result):
            """分析单个检测器的结果"""
            if result.get('status') != 'success':
                return None
            
            if result.get('findings_count', 0) == 0:
                with print_lock:
                    logger.info(f"[{detector_name}] No findings to analyze")
                return None
            
            with print_lock:
                logger.info(f"[{detector_name}] Starting LLM analysis...")
            
            try:
                detector_instance = result.get('detector_instance')
                if not detector_instance:
                    raise Exception("Detector instance not available")
                
                module = self.detector_modules[detector_name]
                analyze_func = module.analyze_apk_with_llm
                
                llm_results = analyze_func(
                    detector=detector_instance,
                    api_key=api_key,
                    base_url=base_url,
                    model=model,
                    output_dir=output_dir
                )
                
                with print_lock:
                    logger.info(f"[{detector_name}] LLM analysis complete")
                
                # 统一格式化结果
                normalized = self._normalize_llm_results(detector_name, llm_results)
                
                return normalized
                
            except Exception as e:
                with print_lock:
                    logger.error(f"[{detector_name}] LLM analysis failed: {e}")
                
                return {
                    'detector_name': detector_name,
                    'status': 'error',
                    'error': str(e)
                }
        
        # 多线程执行 LLM 分析
        llm_analysis_results = {}
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_detector = {
                executor.submit(analyze_detector, name, result): name
                for name, result in self.results['detectors'].items()
                if result.get('status') == 'success' and result.get('findings_count', 0) > 0
            }
            
            for future in as_completed(future_to_detector):
                detector_name = future_to_detector[future]
                try:
                    result = future.result()
                    if result:
                        llm_analysis_results[detector_name] = result
                except Exception as e:
                    logger.error(f"[{detector_name}] LLM exception: {e}")
        
        # 保存 LLM 分析摘要（统一格式）
        if llm_analysis_results:
            apk_name = os.path.basename(self.apk_path).replace('.apk', '')
            llm_summary_file = os.path.join(output_dir, f"{apk_name}_llm_summary.json")
            
            # 构建统一的摘要格式
            unified_summary = {}
            for detector_name, result in llm_analysis_results.items():
                unified_summary[detector_name] = {
                    "detector_name": detector_name,
                    "status": result.get('status', 'unknown'),
                    "findings": result.get('findings', [])
                }
            
            with open(llm_summary_file, 'w', encoding='utf-8') as f:
                json.dump(unified_summary, f, indent=2, ensure_ascii=False)
            
            logger.info(f"\nLLM summary saved to: {llm_summary_file}")
            
            # 打印摘要统计
            self._print_llm_summary(unified_summary)
        
        return llm_analysis_results
    
    def _print_llm_summary(self, summary):
        """打印LLM分析摘要"""
        print("\n" + "=" * 70)
        print("LLM ANALYSIS SUMMARY")
        print("=" * 70)
        
        for detector_name, detector_result in summary.items():
            findings = detector_result.get('findings', [])
            if not findings:
                print(f"\n[{detector_name}]: No findings")
                continue
            
            print(f"\n[{detector_name}]: {len(findings)} findings")
            
            # 统计verdict
            verdicts = {'YES': 0, 'NO': 0, 'UNCERTAIN': 0, 'UNKNOWN': 0, 'ERROR': 0}
            for finding in findings:
                verdict = finding.get('llm_verdict', 'UNKNOWN')
                verdicts[verdict] = verdicts.get(verdict, 0) + 1
            
            print(f"  ✓ Real Vulnerabilities (YES): {verdicts.get('YES', 0)}")
            print(f"  ✗ False Positives (NO): {verdicts.get('NO', 0)}")
            print(f"  ? Uncertain: {verdicts.get('UNCERTAIN', 0)}")
            print(f"  - Error: {verdicts.get('ERROR', 0)}")
            print(f"  - Unknown: {verdicts.get('UNKNOWN', 0)}")
            
            # 显示每个finding的关键信息
            for idx, finding in enumerate(findings, 1):
                class_name = finding.get('class_name', 'Unknown')
                method_name = finding.get('method_name', 'Unknown')
                verdict = finding.get('llm_verdict', 'UNKNOWN')
                confidence = finding.get('llm_confidence', 'N/A')
                
                print(f"  [{idx}] {class_name}.{method_name}")
                print(f"      Verdict: {verdict} ({confidence})")
        
        print("=" * 70)


def process_single_apk_worker(args):
    """
    处理单个APK的worker函数（用于多进程）
    注意：多进程环境下不能使用全局锁，每个进程有独立的内存空间
    """
    apk_path, output_dir, enable_llm, api_key, base_url, model, max_workers, llm_workers, progress_info = args
    idx, total = progress_info
    apk_name = os.path.basename(apk_path)
    
    # 多进程环境下重新配置日志
    logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
    proc_logger = logging.getLogger(__name__)
    logging.getLogger("androguard").setLevel(logging.CRITICAL)
    logging.getLogger("androguard.core.dex").setLevel(logging.CRITICAL)
    logging.getLogger("androguard.core.dex").setLevel(logging.CRITICAL)
    
    print(f"\n🚀 [{idx}/{total}] Starting: {apk_name} (PID: {os.getpid()})")
    
    try:
        detector = UnifiedGhostDetector(apk_path)
        detector.run_all_detectors(max_workers=max_workers)
        
        duration = detector.results.get('total_duration', 0)
        print(f"✅ [{idx}/{total}] {apk_name}: Detection complete ({duration:.1f}s)")
        
        # 保存报告
        detector.save_report(output_dir)
        
        apk_result = {
            'apk_path': apk_path,
            'apk_name': apk_name,
            'status': 'success',
            'duration': duration,
            'detectors': {}
        }
        
        # 收集每个检测器的结果
        for detector_name, result in detector.results['detectors'].items():
            apk_result['detectors'][detector_name] = {
                'status': result.get('status'),
                'findings_count': result.get('findings_count', 0),
                'duration': result.get('duration', 0)
            }
        
        # LLM 分析
        if enable_llm:
            try:
                print(f"🔍 [{idx}/{total}] {apk_name}: Starting LLM analysis...")
                
                llm_results = detector.analyze_with_llm(
                    api_key=api_key,
                    base_url=base_url,
                    model=model,
                    output_dir=output_dir,
                    max_workers=llm_workers
                )
                apk_result['llm_analyzed'] = True
                # 注意：多进程返回时不能包含不可序列化的对象
                # apk_result['llm_results'] = llm_results
                apk_result['llm_results'] = None  # LLM结果已保存到文件
                
                print(f"✅ [{idx}/{total}] {apk_name}: LLM analysis complete")
                    
            except Exception as e:
                print(f"❌ [{idx}/{total}] {apk_name}: LLM analysis failed: {e}")
                
                apk_result['llm_analyzed'] = False
                apk_result['llm_error'] = str(e)
        
        return apk_result
        
    except Exception as e:
        print(f"❌ [{idx}/{total}] {apk_name}: Error - {e}")
        import traceback
        traceback.print_exc()
        
        return {
            'apk_path': apk_path,
            'apk_name': apk_name,
            'status': 'error',
            'error': str(e)
        }


def process_single_unmerged_apk_worker(args):
    """
    处理单个未合并app的worker函数：merge → detect → cleanup
    """
    split_folder, package_name, tmp_dir, output_dir, enable_llm, api_key, base_url, model, max_workers, llm_workers, jar_path, progress_info = args
    idx, total = progress_info
    
    # 多进程环境下重新配置日志
    logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
    proc_logger = logging.getLogger(__name__)
    logging.getLogger("androguard").setLevel(logging.CRITICAL)
    
    print(f"\n🚀 [{idx}/{total}] Starting: {package_name} (PID: {os.getpid()})")
    
    merged_apk = os.path.join(tmp_dir, f"{package_name}.apk")
    
    try:
        # Step 1: Merge the split APK
        print(f"🧩 [{idx}/{total}] {package_name}: Merging split APK...")
        
        # 如果临时文件已存在，先删除（避免冲突）
        if os.path.exists(merged_apk):
            try:
                os.remove(merged_apk)
                print(f"[{idx}/{total}] Removed existing temp file: {merged_apk}")
            except Exception as e:
                print(f"[{idx}/{total}] Warning: Failed to remove temp file: {e}")
        
        merge_single_split_app(split_folder, merged_apk, jar_path=jar_path)
        
        # Step 2: Detection
        print(f"🔍 [{idx}/{total}] {package_name}: Running detection...")
        detector = UnifiedGhostDetector(merged_apk)
        detector.run_all_detectors(max_workers=max_workers)
        
        duration = detector.results.get('total_duration', 0)
        print(f"✅ [{idx}/{total}] {package_name}: Detection complete ({duration:.1f}s)")
        
        # 保存报告
        detector.save_report(output_dir)
        
        apk_result = {
            'apk_path': merged_apk,
            'apk_name': f"{package_name}.apk",
            'status': 'success',
            'duration': duration,
            'detectors': {}
        }
        
        # 收集每个检测器的结果
        for detector_name, result in detector.results['detectors'].items():
            apk_result['detectors'][detector_name] = {
                'status': result.get('status'),
                'findings_count': result.get('findings_count', 0),
                'duration': result.get('duration', 0)
            }
        
        # LLM 分析
        if enable_llm:
            try:
                print(f"🤖 [{idx}/{total}] {package_name}: Starting LLM analysis...")
                
                llm_results = detector.analyze_with_llm(
                    api_key=api_key,
                    base_url=base_url,
                    model=model,
                    output_dir=output_dir,
                    max_workers=llm_workers
                )
                apk_result['llm_analyzed'] = True
                apk_result['llm_results'] = None
                
                print(f"✅ [{idx}/{total}] {package_name}: LLM analysis complete")
                    
            except Exception as e:
                print(f"❌ [{idx}/{total}] {package_name}: LLM analysis failed: {e}")
                apk_result['llm_analyzed'] = False
                apk_result['llm_error'] = str(e)
        
        return apk_result
        
    except Exception as e:
        print(f"❌ [{idx}/{total}] {package_name}: Error - {e}")
        
        # 不要打印 traceback，会导致内存溢出
        # 只记录关键错误信息
        error_str = str(e)
        if len(error_str) > 500:
            error_str = error_str[:500] + "..."
        
        return {
            'apk_path': 'unknown',
            'apk_name': f"{package_name}.apk",
            'status': 'error',
            'error': error_str
        }
    
    finally:
        # Step 3: Cleanup merged APK
        if os.path.exists(merged_apk):
            try:
                os.remove(merged_apk)
                print(f"🗑️  [{idx}/{total}] {package_name}: Cleaned up merged APK")
            except Exception as e:
                print(f"[WARN] [{idx}/{total}] {package_name}: Failed to cleanup {merged_apk}: {e}")


def batch_analyze_unmerged_directory(unmerged_dir, output_dir=None, enable_llm=False,
                                    api_key=None, base_url="https://api.deepseek.com/v1",
                                    model="deepseek-chat", max_workers=4, llm_workers=2, 
                                    apk_workers=8, merge_jar_path=None):
    """
    批量分析未合并目录中的split APK文件夹（按需merge → detect → cleanup）
    节省磁盘空间：同时只有1个merged APK在磁盘上
    """
    unmerged_root = os.path.abspath(unmerged_dir)
    
    # 扫描split folders
    split_folders = sorted([
        name for name in os.listdir(unmerged_root)
        if os.path.isdir(os.path.join(unmerged_root, name))
    ])
    
    if not split_folders:
        print(f"No split APK folders found in {unmerged_root}")
        return None
    
    # 创建tmp目录用于merge
    script_dir = os.path.dirname(os.path.abspath(__file__))
    tmp_dir = os.path.join(script_dir, "tmp")
    os.makedirs(tmp_dir, exist_ok=True)
    
    # 获取CPU核心数
    cpu_count = multiprocessing.cpu_count()
    
    print(f"\n{'='*80}")
    print(f"BATCH UNIFIED GHOST DETECTION - Unmerged Split APKs")
    print(f"{'='*80}")
    print(f"Unmerged Directory: {unmerged_root}")
    print(f"Split Apps Count: {len(split_folders)}")
    print(f"CPU Cores: {cpu_count}")
    print(f"Temporary Merge Dir: {tmp_dir}")
    print(f"LLM Analysis: {enable_llm}")
    print(f"🔥 APK Parallel Processes: {apk_workers}")
    print(f"   Detection Workers per APK: {max_workers}")
    print(f"   LLM Workers per APK: {llm_workers}")
    print(f"{'='*80}\n")
    
    if output_dir is None:
        output_dir = os.path.join(script_dir, "unified_ghost_reports")
    
    os.makedirs(output_dir, exist_ok=True)
    
    batch_start_time = time.time()
    all_results = []
    completed_count = 0
    
    # 准备任务参数，跳过已处理的app
    tasks = []
    skipped_count = 0
    
    for idx, folder_name in enumerate(split_folders, 1):
        split_folder_path = os.path.join(unmerged_root, folder_name)
        
        # 检查是否已经存在报告文件（断点续传）
        report_file = os.path.join(output_dir, f"{folder_name}_unified_report.json")
        if os.path.exists(report_file):
            skipped_count += 1
            print(f"⏭️  [{idx}/{len(split_folders)}] Skipping {folder_name}: already processed")
            continue
        
        # 先收集所有待处理的任务（不包含 progress_info）
        task_args = (
            split_folder_path,      # split_folder
            folder_name,            # package_name
            tmp_dir,                # tmp_dir
            output_dir,             # output_dir
            enable_llm,             # enable_llm
            api_key,                # api_key
            base_url,               # base_url
            model,                  # model
            max_workers,            # max_workers
            llm_workers,            # llm_workers
            merge_jar_path or DEFAULT_MERGER_JAR,  # jar_path
            None  # progress_info 先留空，后续填充
        )
        tasks.append(task_args)
    
    if skipped_count > 0:
        print(f"\n✅ Skipped {skipped_count} already-processed apps")
    
    if not tasks:
        print("\n✅ All apps already processed! Nothing to do.")
        return None
    
    # 现在用剩余任务总数更新所有任务的 progress_info
    remaining_total = len(tasks)
    tasks_with_progress = []
    for task_idx, task_args in enumerate(tasks, 1):
        # 重新构建 task_args，添加正确的 progress_info
        new_task_args = task_args[:-1] + ((task_idx, remaining_total),)
        tasks_with_progress.append(new_task_args)
    
    print(f"📋 Remaining tasks: {remaining_total}/{len(split_folders)}\n")
    
    # 🔥 使用多进程真正并行处理
    print(f"🚀 Starting {apk_workers} parallel processes...\n")
    
    crash_reasons = []

    with ProcessPoolExecutor(max_workers=apk_workers) as executor:
        future_to_idx = {}
        
        for task_args in tasks_with_progress:
            future = executor.submit(process_single_unmerged_apk_worker, task_args)
            future_to_idx[future] = task_args[11][0]  # progress_info idx
        
        # 收集结果并显示进度
        for future in as_completed(future_to_idx):
            idx = future_to_idx[future]
            try:
                result = future.result()
                all_results.append(result)
            except Exception as e:
                # Worker crashed, capture more details
                error_msg = str(e)
                print(f"❌ Worker {idx} crashed: {error_msg[:200]}")
                crash_reasons.append(error_msg)
                
                # 如果是内存相关的错误，建议减少并行数
                if 'Killed' in error_msg or 'terminated' in error_msg or 'memory' in error_msg.lower():
                    print(f"   💡 Suggestion: Try reducing --apk-workers (currently {apk_workers})")
                
                all_results.append({
                    'apk_path': 'unknown',
                    'apk_name': f'task_{idx}',
                    'status': 'error',
                    'error': error_msg
                })
            
            completed_count += 1
            elapsed = time.time() - batch_start_time
            avg_time = elapsed / completed_count
            remaining = (len(split_folders) - completed_count) * avg_time
            
            print(
                f"📊 Progress: {completed_count}/{len(split_folders)} completed "
                f"({100*completed_count/len(split_folders):.1f}%) | "
                f"Elapsed: {elapsed:.1f}s | "
                f"ETA: {remaining:.1f}s"
            )

    if crash_reasons:
        print(f"\n[WARN] Workers crashed: {len(crash_reasons)} times")
        # 输出出现频率最高的前3个原因，方便排查
        from collections import Counter
        top_reasons = Counter(crash_reasons).most_common(3)
        for rank, (reason, count) in enumerate(top_reasons, 1):
            print(f"  #{rank} ({count}): {reason[:200]}")
    
    batch_duration = time.time() - batch_start_time
    
    # 清理tmp目录
    try:
        if os.path.exists(tmp_dir) and not os.listdir(tmp_dir):
            os.rmdir(tmp_dir)
            print(f"🗑️  Cleaned up empty tmp directory: {tmp_dir}")
    except Exception as e:
        print(f"[WARN] Failed to cleanup tmp directory: {e}")
    
    # 生成批量汇总报告
    summary = generate_batch_summary(all_results, batch_duration, output_dir, enable_llm)
    
    return summary


def batch_analyze_directory(directory, output_dir=None, enable_llm=False,
                           api_key=None, base_url="https://api.deepseek.com/v1",
                           model="deepseek-chat", max_workers=4, llm_workers=2, 
                           apk_workers=8):
    """批量分析目录中的所有APK（多进程并行）
    
    参数说明：
    - apk_workers: 同时处理的APK数量（并行处理多少个APK）
    - max_workers: 每个APK内部的检测器并行度（通常设为4，因为有4个检测器）
    - llm_workers: 每个APK内部的LLM分析并行度
    
    推荐配置：
    - 高吞吐量：apk_workers=8-16, max_workers=4
    - 内存受限：apk_workers=4-8, max_workers=4
    """
    apk_files = sorted(list(Path(directory).glob('**/*.apk')))
    if not apk_files:
        print(f"No APK files found in {directory}")
        return None
    
    # 获取CPU核心数
    cpu_count = multiprocessing.cpu_count()
    
    print(f"\n{'='*80}")
    print(f"BATCH UNIFIED GHOST DETECTION - 🔥 Multi-Process Parallel")
    print(f"{'='*80}")
    print(f"Directory: {directory}")
    print(f"APK Count: {len(apk_files)}")
    print(f"CPU Cores: {cpu_count}")
    print(f"LLM Analysis: {enable_llm}")
    print(f"🔥 APK Parallel Processes: {apk_workers} (同时处理{apk_workers}个APK，真正并行)")
    print(f"   Detection Workers per APK: {max_workers}")
    print(f"   LLM Workers per APK: {llm_workers}")
    print(f"{'='*80}\n")
    
    if output_dir is None:
        output_dir = os.path.join(directory, "unified_ghost_reports")
    
    os.makedirs(output_dir, exist_ok=True)
    
    batch_start_time = time.time()
    all_results = []
    completed_count = 0
    
    # 准备任务参数（多进程需要可序列化的参数），跳过已处理的APK
    tasks = []
    skipped_count = 0
    
    # 先计算剩余任务总数
    remaining_total = 0
    for apk_file in apk_files:
        apk_name = os.path.basename(str(apk_file)).replace('.apk', '')
        report_file = os.path.join(output_dir, f"{apk_name}_unified_report.json")
        if not os.path.exists(report_file):
            remaining_total += 1
    
    for idx, apk_file in enumerate(apk_files, 1):
        apk_name = os.path.basename(str(apk_file)).replace('.apk', '')
        
        # 检查是否已经存在报告文件（断点续传）
        report_file = os.path.join(output_dir, f"{apk_name}_unified_report.json")
        if os.path.exists(report_file):
            skipped_count += 1
            print(f"⏭️  [{idx}/{len(apk_files)}] Skipping {apk_name}: already processed")
            continue
        
        # 使用任务列表长度作为新的索引（从1开始）
        task_idx = len(tasks) + 1
        task_args = (
            str(apk_file),      # apk_path
            output_dir,         # output_dir
            enable_llm,         # enable_llm
            api_key,            # api_key
            base_url,           # base_url
            model,              # model
            max_workers,        # max_workers
            llm_workers,        # llm_workers
            (task_idx, remaining_total)  # progress_info: 使用固定的剩余任务总数
        )
        tasks.append(task_args)
    
    if skipped_count > 0:
        print(f"\n✅ Skipped {skipped_count} already-processed APKs")
    
    if not tasks:
        print("\n✅ All APKs already processed! Nothing to do.")
        return None
    
    print(f"📋 Remaining tasks: {len(tasks)}/{len(apk_files)}\n")
    
    # 🔥 使用多进程真正并行处理APK
    print(f"🚀 Starting {apk_workers} parallel processes...")
    
    with ProcessPoolExecutor(max_workers=apk_workers) as executor:
        future_to_idx = {}
        
        for task_args in tasks:
            future = executor.submit(process_single_apk_worker, task_args)
            future_to_idx[future] = task_args[8][0]  # progress_info idx
        
        # 收集结果并显示进度（按完成顺序）
        for future in as_completed(future_to_idx):
            idx = future_to_idx[future]
            try:
                result = future.result()
                all_results.append(result)
            except Exception as e:
                # Worker crashed, create error result
                print(f"❌ Worker {idx} crashed: {str(e)[:200]}")
                all_results.append({
                    'apk_path': 'unknown',
                    'apk_name': f'task_{idx}',
                    'status': 'error',
                    'error': str(e)
                })
            
            completed_count += 1
            elapsed = time.time() - batch_start_time
            avg_time = elapsed / completed_count
            remaining = (len(apk_files) - completed_count) * avg_time
            
            print(
                f"📊 Progress: {completed_count}/{len(apk_files)} completed "
                f"({100*completed_count/len(apk_files):.1f}%) | "
                f"Elapsed: {elapsed:.1f}s | "
                f"ETA: {remaining:.1f}s"
            )
    
    batch_duration = time.time() - batch_start_time
    
    # 生成批量汇总报告
    summary = generate_batch_summary(all_results, batch_duration, output_dir, enable_llm)
    
    return summary


def generate_batch_summary(all_results, batch_duration, output_dir, enable_llm):
    """生成批量分析汇总报告"""
    print(f"\n{'='*80}")
    print("BATCH ANALYSIS SUMMARY")
    print(f"{'='*80}")
    
    total_apks = len(all_results)
    successful = sum(1 for r in all_results if r['status'] == 'success')
    failed = total_apks - successful
    
    # 统计每个检测器的发现
    detector_stats = {}
    for result in all_results:
        if result['status'] == 'success':
            for detector_name, detector_result in result.get('detectors', {}).items():
                if detector_name not in detector_stats:
                    detector_stats[detector_name] = {
                        'total_findings': 0,
                        'apks_with_findings': 0
                    }
                
                findings_count = detector_result.get('findings_count', 0)
                detector_stats[detector_name]['total_findings'] += findings_count
                if findings_count > 0:
                    detector_stats[detector_name]['apks_with_findings'] += 1
    
    print(f"\nTotal APKs: {total_apks}")
    print(f"  Successful: {successful}")
    print(f"  Failed: {failed}")
    print(f"  Total Duration: {batch_duration:.2f}s")
    print(f"  Average per APK: {batch_duration/total_apks:.2f}s")
    
    print(f"\n{'='*80}")
    print("DETECTOR STATISTICS")
    print(f"{'='*80}")
    
    for detector_name, stats in detector_stats.items():
        print(f"\n[{detector_name}]")
        print(f"  Total Findings: {stats['total_findings']}")
        print(f"  APKs with Findings: {stats['apks_with_findings']}/{successful}")
    
    # LLM 分析统计
    if enable_llm:
        print(f"\n{'='*80}")
        print("LLM ANALYSIS STATISTICS")
        print(f"{'='*80}")

        # 汇总所有llm_summary.json，统计NO/YES/UNCERTAIN/UNKNOWN
        llm_verdicts = {'YES': 0, 'NO': 0, 'UNCERTAIN': 0, 'UNKNOWN': 0}
        summary_files = []
        for result in all_results:
            apk_name = result.get('apk_name')
            if not apk_name:
                continue
            llm_summary_path = os.path.join(output_dir, f"{apk_name.replace('.apk','')}_llm_summary.json")
            if os.path.exists(llm_summary_path):
                summary_files.append(llm_summary_path)

        for summary_file in summary_files:
            try:
                with open(summary_file, 'r', encoding='utf-8') as f:
                    summary_data = json.load(f)
                for detector_result in summary_data.values():
                    findings = detector_result.get('findings', [])
                    for finding in findings:
                        verdict = finding.get('llm_verdict', 'UNKNOWN')
                        verdict = verdict if verdict in llm_verdicts else 'UNKNOWN'
                        llm_verdicts[verdict] = llm_verdicts.get(verdict, 0) + 1
            except Exception as e:
                print(f"[WARN] Failed to parse {summary_file}: {e}")

        print(f"\nLLM Verdicts (All Detectors):")
        print(f"  ✓ Real Vulnerabilities (YES): {llm_verdicts['YES']}")
        print(f"  ✗ False Positives (NO): {llm_verdicts['NO']}")
        print(f"  ? Uncertain: {llm_verdicts['UNCERTAIN']}")
        print(f"  - Unknown: {llm_verdicts['UNKNOWN']}")
    
    # 保存汇总报告
    summary = {
        'analysis_type': 'batch_unified_ghost',
        'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
        'total_apks': total_apks,
        'successful': successful,
        'failed': failed,
        'batch_duration': round(batch_duration, 2),
        'detector_statistics': detector_stats,
        'llm_enabled': enable_llm,
        'results': all_results
    }
    
    if enable_llm:
        summary['llm_verdicts'] = llm_verdicts
    
    summary_file = os.path.join(output_dir, 'unified_batch_summary.json')
    with open(summary_file, 'w', encoding='utf-8') as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)
    
    print(f"\n{'='*80}")
    print(f"Batch summary saved to: {summary_file}")
    print(f"{'='*80}")
    
    return summary


def main():
    if len(sys.argv) < 2:
        print("Usage: python detect_all_ghosts.py <apk_file_or_directory> [options]")
        print("\nOptions:")
        print("  --batch                  Batch mode: process directory of APKs")
        print("  --output <dir>           Output directory for reports")
        print("  --llm                    Enable LLM analysis")
        print("  --api-key <key>          OpenAI API Key (or set OPENAI_API_KEY env var)")
        print("  --base-url <url>         API base URL (default: https://api.deepseek.com/v1)")
        print("  --model <model>          Model name (default: deepseek-chat)")
        print("  --workers <n>            Detection worker threads per APK (default: 4, max 4)")
        print("  --llm-workers <n>        LLM worker threads per APK (default: 2)")
        print("  --apk-workers <n>        🔥 APK并行处理数 - 同时处理多少个APK (default: 8)")
        print("  --merge-unmerged-dir <dir>  Merge split APK folders first, then detect")
        print("  --merge-output-dir <dir>   Output directory for merged APKs (default: same as unmerged dir)")
        print("  --merge-jar <path>         APKEditor jar path (default: merger_plus_analyzer/APKEditor-1.4.1.jar)")
        print("  --merge-temp-root <dir>    Temp directory for merging (optional)")
        print("  --keep-original-splits     Keep original split APK folders (default: delete after merge)")
        print("\n⚠️  重要说明：")
        print("  --apk-workers: 控制同时处理多少个APK（推荐8-16）")
        print("  --workers:     控制每个APK内部4个检测器的并行度（推荐4，最大4）")
        print("\nExamples:")
        print("  # Single APK detection (4 detectors run in parallel)")
        print("  python detect_all_ghosts.py app.apk")
        print("\n  # Single APK with LLM analysis")
        print("  export OPENAI_API_KEY='sk-...'")
        print("  python detect_all_ghosts.py app.apk --llm")
        print("\n  # 🔥 推荐：8个APK并行，每个APK 4个检测器并行")
        print("  python detect_all_ghosts.py ./APK --batch --apk-workers 8 --workers 4")
        print("\n  # 高性能：16个APK并行（需要足够内存）")
        print("  python detect_all_ghosts.py ./APK --batch --apk-workers 16 --workers 4")
        print("\n  # 🎯 你要的配置：8个APK并行检测")
        print("  python detect_all_ghosts.py ./APK --batch --apk-workers 8")
        print("\n  # Batch with LLM (recommend lower apk-workers)")
        print("  python detect_all_ghosts.py ./APK --batch --llm --apk-workers 4")
        sys.exit(1)
    
    path = sys.argv[1]
    
    output_dir = None
    enable_llm = False
    batch_mode = False
    api_key = os.environ.get('OPENAI_API_KEY')
    base_url = "https://api.deepseek.com/v1"
    model = "deepseek-chat"
    max_workers = 4
    llm_workers = 2
    apk_workers = 8
    merge_unmerged_dir = None
    merge_output_dir = None
    merge_temp_root = None
    merge_jar_path = DEFAULT_MERGER_JAR
    delete_original_splits = True
    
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
        elif sys.argv[i] == '--workers' and i + 1 < len(sys.argv):
            max_workers = int(sys.argv[i + 1])
            i += 2
        elif sys.argv[i] == '--llm-workers' and i + 1 < len(sys.argv):
            llm_workers = int(sys.argv[i + 1])
            i += 2
        elif sys.argv[i] == '--apk-workers' and i + 1 < len(sys.argv):
            apk_workers = int(sys.argv[i + 1])
            i += 2
        elif sys.argv[i] == '--merge-unmerged-dir' and i + 1 < len(sys.argv):
            merge_unmerged_dir = sys.argv[i + 1]
            i += 2
        elif sys.argv[i] == '--merge-output-dir' and i + 1 < len(sys.argv):
            merge_output_dir = sys.argv[i + 1]
            i += 2
        elif sys.argv[i] == '--merge-jar' and i + 1 < len(sys.argv):
            merge_jar_path = sys.argv[i + 1]
            i += 2
        elif sys.argv[i] == '--merge-temp-root' and i + 1 < len(sys.argv):
            merge_temp_root = sys.argv[i + 1]
            i += 2
        elif sys.argv[i] == '--keep-original-splits':
            delete_original_splits = False
            i += 1
        else:
            print(f"Unknown option: {sys.argv[i]}")
            sys.exit(1)
    
    if not os.path.exists(path):
        print(f"Error: {path} not found")
        sys.exit(1)

    merge_target_dir = merge_unmerged_dir
    # 自动处理默认的未合并目录
    if merge_target_dir is None and os.path.isdir(path):
        if os.path.abspath(path) == os.path.abspath(DEFAULT_UNMERGED_DIR):
            merge_target_dir = path

    if merge_target_dir:
        print(f"🧩 Merging split APKs on-demand (per-app merge → detect → cleanup)...")
        batch_analyze_unmerged_directory(
            unmerged_dir=merge_target_dir,
            output_dir=output_dir,
            enable_llm=enable_llm,
            api_key=api_key,
            base_url=base_url,
            model=model,
            max_workers=max_workers,
            llm_workers=llm_workers,
            apk_workers=apk_workers,
            merge_jar_path=merge_jar_path,
        )
        return
    
    # 批量模式
    if batch_mode or os.path.isdir(path):
        if not os.path.isdir(path):
            print(f"Error: {path} is not a directory")
            sys.exit(1)
        
        if enable_llm and not api_key:
            print("\nError: LLM analysis enabled but no API key provided.")
            sys.exit(1)
        
        batch_analyze_directory(
            directory=path,
            output_dir=output_dir,
            enable_llm=enable_llm,
            api_key=api_key,
            base_url=base_url,
            model=model,
            max_workers=max_workers,
            llm_workers=llm_workers,
            apk_workers=apk_workers
        )
        return
    
    # 单APK模式
    apk_path = path
    
    detector = UnifiedGhostDetector(apk_path)
    detector.run_all_detectors(max_workers=max_workers)
    detector.print_summary()
    detector.save_report(output_dir)
    
    # LLM 分析
    if enable_llm:
        if not api_key:
            print("\nError: LLM analysis enabled but no API key provided.")
            sys.exit(1)
        
        detector.analyze_with_llm(
            api_key=api_key,
            base_url=base_url,
            model=model,
            output_dir=output_dir,
            max_workers=llm_workers
        )


if __name__ == "__main__":
    main()

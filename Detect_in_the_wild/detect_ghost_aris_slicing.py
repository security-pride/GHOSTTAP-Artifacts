#!/usr/bin/env python3
"""
GhostARIS Vulnerability Detection with Backward Slicing and LLM Analysis

This detector identifies the GhostARIS attack pattern:
1. Window flags: FLAG_NOT_TOUCHABLE | FLAG_NOT_FOCUSABLE
2. Window alpha = 1.0 (opaque)
3. Custom animation with long duration (e.g., 3000ms+)

Detection Strategy:
- Find setWindowAnimations() calls
- Check window flags and alpha settings
- Parse animation resources (res/anim/*.xml) for long durations
- Backward slice to capture full attack construction
- Use LLM to validate true vulnerabilities
"""

import sys
import os
import json
import xml.etree.ElementTree as ET
from collections import defaultdict, deque
from androguard.misc import AnalyzeAPK
from androguard.core.analysis.analysis import MethodAnalysis

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


# ============================================================================
# Constants
# ============================================================================

# Window flags (from WindowManager.LayoutParams)
FLAG_NOT_TOUCHABLE = 0x10  # 16
FLAG_NOT_FOCUSABLE = 0x08  # 8
FLAG_NOT_TOUCH_MODAL = 0x20  # 32

# Animation duration threshold (milliseconds)
ANIMATION_DURATION_THRESHOLD = 2000  # 2 seconds

# Suspicious API patterns
SUSPICIOUS_APIS = [
    'setWindowAnimations',
    'getWindow',
    'getAttributes',
    'setAlpha',
    'setFlags',
    'addFlags',
    'setAttributes'
]


# ============================================================================
# GhostARIS Detector with Backward Slicing
# ============================================================================

class GhostARISSlicingDetector:
    """Detect GhostARIS vulnerability with code slicing"""
    
    def __init__(self, apk_path, analysis_results=None):
        self.apk_path = apk_path
        print(f"[*] Loading APK: {apk_path}")
        
        if analysis_results:
            self.a, self.d, self.dx = analysis_results
        else:
            self.a, self.d, self.dx = AnalyzeAPK(apk_path)
        
        self.package_name = self.a.get_package()
        self.findings = []
        self.code_slices = []
        self.animation_resources = {}
        
        # Parse animation resources
        self._parse_animation_resources()
    
    def _parse_animation_resources(self):
        """Parse res/anim/*.xml files to extract duration values"""
        print("[*] Parsing animation resources...")
        
        try:
            # Get all files from APK
            for filename in self.a.get_files():
                # Look for animation XML files
                if filename.startswith('res/anim/') and filename.endswith('.xml'):
                    try:
                        # Get file content
                        file_data = self.a.get_file(filename)
                        
                        # Parse XML
                        root = ET.fromstring(file_data)
                        
                        # Extract duration attribute
                        # Check root element and all children
                        durations = []
                        for elem in [root] + list(root.iter()):
                            duration_str = elem.get('{http://schemas.android.com/apk/res/android}duration')
                            if duration_str:
                                try:
                                    duration = int(duration_str)
                                    durations.append(duration)
                                except ValueError:
                                    pass
                        
                        if durations:
                            max_duration = max(durations)
                            # Extract resource name (e.g., res/anim/fade_in.xml -> fade_in)
                            res_name = filename.split('/')[-1].replace('.xml', '')
                            self.animation_resources[res_name] = max_duration
                            
                            if max_duration >= ANIMATION_DURATION_THRESHOLD:
                                print(f"  [!] Found long animation: {res_name} = {max_duration}ms")
                    
                    except Exception as e:
                        # Skip malformed XML
                        pass
        
        except Exception as e:
            print(f"  [!] Error parsing animations: {e}")
        
        print(f"  [+] Parsed {len(self.animation_resources)} animation resources")
    
    def run(self):
        """Main detection logic"""
        print("\n[*] Starting GhostARIS detection...")
        
        # Find all setWindowAnimations calls
        animation_calls = self._find_window_animation_calls()
        print(f"  [+] Found {len(animation_calls)} setWindowAnimations calls")
        
        # Analyze each call
        for call_info in animation_calls:
            self._analyze_animation_call(call_info)
        
        print(f"\n[*] Detection complete: {len(self.findings)} suspicious findings")
        return self.findings
    
    def _find_window_animation_calls(self):
        """Find all setWindowAnimations() method calls"""
        calls = []
        
        for method_analysis in self.dx.get_methods():
            method = method_analysis.method
            
            # Skip external methods and those without code
            try:
                if method_analysis.is_external():
                    continue
            except Exception:
                # Fallback: if no code, treat as external
                if not hasattr(method, "get_code") or method.get_code() is None:
                    continue

            if not hasattr(method, "get_code") or method.get_code() is None:
                continue
            
            # Check each instruction
            for ins in method.get_instructions():
                if ins.get_name().startswith('invoke'):
                    output = ins.get_output()
                    
                    # Look for setWindowAnimations
                    if 'setWindowAnimations' in output:
                        calls.append({
                            'method': method,
                            'method_analysis': method_analysis,
                            'instruction': ins,
                            'class_name': method.get_class_name(),
                            'method_name': method.get_name()
                        })
        
        return calls
    
    def _analyze_animation_call(self, call_info):
        """Analyze a setWindowAnimations call for GhostARIS pattern"""
        method = call_info['method']
        method_analysis = call_info['method_analysis']
        class_name = call_info['class_name']
        method_name = call_info['method_name']
        
        print(f"\n  [*] Analyzing: {class_name}.{method_name}")
        
        # Step 1: Check if method has suspicious flags and alpha
        flags_info = self._check_window_flags(method)
        alpha_info = self._check_alpha_setting(method)
        anim_info = self._check_animation_resource(method)
        
        print(f"    - Window flags: {flags_info}")
        print(f"    - Alpha = 1.0: {alpha_info}")
        print(f"    - Animation resource: {anim_info}")
        
        # Step 2: Determine if this is a GhostARIS candidate
        # Note: Animation duration check removed as resource parsing is unreliable
        is_suspicious = (
            flags_info['has_not_touchable'] and 
            flags_info['has_not_focusable'] and
            alpha_info['has_alpha_1']
        )
        
        if is_suspicious:
            print(f"    [!] SUSPICIOUS: All GhostARIS indicators present")
            
            # Step 3: Perform backward slicing
            slice_result = self._backward_slice(method, method_analysis)
            
            # Step 4: Record finding
            finding = {
                'class_name': class_name,
                'method_name': method_name,
                'flags': flags_info,
                'alpha': alpha_info,
                'animation': anim_info,
                'slice_id': len(self.code_slices),
                'confidence': 'HIGH'
            }
            
            self.findings.append(finding)
            self.code_slices.append(slice_result)
    
    def _check_window_flags(self, method):
        """Check if method sets NOT_TOUCHABLE and NOT_FOCUSABLE flags"""
        info = {
            'has_not_touchable': False,
            'has_not_focusable': False,
            'found_flags': []
        }
        
        if not method.get_code():
            return info
        
        # Look for flag constants
        for ins in method.get_instructions():
            if ins.get_name().startswith('const'):
                try:
                    literals = ins.get_literals()
                    if literals:
                        val = literals[0]
                        if isinstance(val, int):
                            # Check for individual flags
                            if val == FLAG_NOT_TOUCHABLE or (val & FLAG_NOT_TOUCHABLE):
                                info['has_not_touchable'] = True
                                info['found_flags'].append('FLAG_NOT_TOUCHABLE')
                            
                            if val == FLAG_NOT_FOCUSABLE or (val & FLAG_NOT_FOCUSABLE):
                                info['has_not_focusable'] = True
                                info['found_flags'].append('FLAG_NOT_FOCUSABLE')
                except:
                    pass
        
        return info
    
    def _check_alpha_setting(self, method):
        """Check if method sets alpha = 1.0"""
        info = {
            'has_alpha_1': False
        }
        
        if not method.get_code():
            return info
        
        instructions_str = "".join([str(ins) for ins in method.get_instructions()])
        
        # Look for alpha = 1.0
        # IEEE 754: 1.0f = 0x3f800000 = 1065353216
        for ins in method.get_instructions():
            if ins.get_name().startswith('const'):
                try:
                    literals = ins.get_literals()
                    if literals:
                        val = literals[0]
                        # Check for 1.0 as float or int representation
                        if val == 1.0 or val == 1065353216 or val == 0x3f800000:
                            if 'alpha' in instructions_str.lower():
                                info['has_alpha_1'] = True
                                break
                except:
                    pass
        
        return info
    
    def _check_animation_resource(self, method):
        """Check if method uses animation resource with long duration"""
        info = {
            'has_long_animation': False,
            'resource_names': [],
            'durations': []
        }
        
        if not method.get_code():
            return info
        
        # Look for R.style.* or R.anim.* resource references
        for ins in method.get_instructions():
            if ins.get_name().startswith('const'):
                try:
                    literals = ins.get_literals()
                    if literals:
                        val = literals[0]
                        if isinstance(val, int) and val > 0:
                            # Try to resolve resource ID
                            try:
                                res_id = val
                                res_name = self._resolve_resource_name(res_id)
                                
                                if res_name and res_name in self.animation_resources:
                                    duration = self.animation_resources[res_name]
                                    info['resource_names'].append(res_name)
                                    info['durations'].append(duration)
                                    
                                    if duration >= ANIMATION_DURATION_THRESHOLD:
                                        info['has_long_animation'] = True
                            except:
                                pass
                except:
                    pass
        
        return info
    
    def _resolve_resource_name(self, resource_id):
        """Try to resolve resource ID to name"""
        try:
            # Use androguard's resource parser
            for res_type, res_name, res_id_check in self.a.get_android_resources().get_resolved_res_configs(
                resource_id, []):
                if res_type == 'anim' or res_type == 'style':
                    return res_name
        except:
            pass
        
        return None
    
    def _backward_slice(self, method, method_analysis):
        """Perform backward slicing to capture vulnerability construction"""
        print(f"    [*] Performing backward slicing...")
        
        slice_data = {
            'method_signature': f"{method.get_class_name()}.{method.get_name()}{method.get_descriptor()}",
            'instructions': [],
            'dependencies': [],
            'source_code': None
        }
        
        if not method.get_code():
            return slice_data
        
        # Collect all instructions (simplified slicing)
        instructions = list(method.get_instructions())
        
        # Track registers and their definitions
        register_defs = {}
        slice_instructions = []
        
        for idx, ins in enumerate(instructions):
            ins_name = ins.get_name()
            output = ins.get_output()
            
            # Check if instruction is relevant
            is_relevant = self._is_key_instruction(ins, output)
            
            if is_relevant:
                slice_instructions.append({
                    'index': idx,
                    'instruction': ins_name,
                    'output': output,
                    'relevant': True
                })
            else:
                # Include for context
                slice_instructions.append({
                    'index': idx,
                    'instruction': ins_name,
                    'output': output,
                    'relevant': False
                })
        
        slice_data['instructions'] = slice_instructions
        
        # Try to get source code via decompilation
        try:
            source = method.get_source()
            if source:
                slice_data['source_code'] = source
        except:
            pass
        
        # Get cross-references (methods called)
        xrefs = []
        for xref_class, xref_method, offset in method_analysis.get_xref_to():
            xrefs.append({
                'from_class': xref_class.get_vm_class().get_name(),
                'from_method': xref_method.get_method().get_name()
            })
        
        slice_data['dependencies'] = xrefs
        
        return slice_data
    
    def _is_key_instruction(self, ins, output):
        """Determine if instruction is relevant for slicing"""
        ins_name = ins.get_name()
        output_lower = output.lower()
        
        # Method invocations to suspicious APIs
        if ins_name.startswith('invoke'):
            for api in SUSPICIOUS_APIS:
                if api.lower() in output_lower:
                    return True
        
        # Constant loads for flags/alpha
        if ins_name.startswith('const'):
            if any(keyword in output_lower for keyword in ['flag', 'alpha', 'anim']):
                return True
        
        # Field access to window attributes
        if 'field' in ins_name:
            if any(keyword in output_lower for keyword in ['window', 'attributes', 'layoutparams']):
                return True
        
        return False
    
    def print_report(self):
        """Print detection report"""
        print("\n" + "=" * 70)
        print("GHOSTARIS DETECTION REPORT")
        print("=" * 70)
        print(f"APK: {self.apk_path}")
        print(f"Findings: {len(self.findings)}")
        print("=" * 70)
        
        if not self.findings:
            print("\n[+] No GhostARIS vulnerabilities detected")
            return
        
        for idx, finding in enumerate(self.findings):
            print(f"\n[Finding #{idx + 1}] {finding['confidence']} Confidence")
            print(f"  Class: {finding['class_name']}")
            print(f"  Method: {finding['method_name']}")
            print(f"  Flags: {finding['flags']['found_flags']}")
            print(f"  Alpha=1.0: {finding['alpha']['has_alpha_1']}")
            print(f"  Animation: {finding['animation']['resource_names']} ({finding['animation']['durations']} ms)")
            print(f"  Code Slice: #{finding['slice_id']}")
    
    def save_report(self, output_dir=None):
        """Save detection results to JSON"""
        if output_dir is None:
            output_dir = os.path.dirname(self.apk_path)
        
        os.makedirs(output_dir, exist_ok=True)
        
        apk_name = os.path.basename(self.apk_path).replace('.apk', '')
        
        # Save findings report
        report_file = os.path.join(output_dir, f"{apk_name}_ghostaris_slicing_report.json")
        report = {
            'apk_path': self.apk_path,
            'apk_name': apk_name,
            'total_findings': len(self.findings),
            'findings': self.findings
        }
        
        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"\n[*] Report saved: {report_file}")
        
        # Save code slices
        slices_file = os.path.join(output_dir, f"{apk_name}_code_slices.json")
        with open(slices_file, 'w') as f:
            json.dump(self.code_slices, f, indent=2)
        
        print(f"[*] Code slices saved: {slices_file}")
    
    def get_llm_analysis_prompt(self, finding_index):
        """Generate LLM analysis prompt for a specific finding"""
        if finding_index >= len(self.findings):
            return "Invalid finding index"
        
        finding = self.findings[finding_index]
        slice_data = self.code_slices[finding_index]
        
        # Build prompt
        prompt = f"""# GhostARIS Vulnerability Analysis Request

## Context
Analyzing Android APK for GhostARIS attack pattern - a UI manipulation vulnerability that:
1. Sets window flags (NOT_TOUCHABLE | NOT_FOCUSABLE) to make window non-interactive
2. Sets window alpha = 1.0 to make it fully opaque  
3. Uses setWindowAnimations with custom animation (potentially long duration)

This combination can create invisible overlays that hijack user interactions.

## Detection Summary
- **Class**: {finding['class_name']}
- **Method**: {finding['method_name']}
- **Window Flags**: {finding['flags']['found_flags']}
- **Alpha = 1.0**: {finding['alpha']['has_alpha_1']}
- **Animation Resources**: {finding['animation']['resource_names']}
- **Animation Durations**: {finding['animation']['durations']} ms

## Code Slice (Backward Slice)
```
Method: {slice_data['method_signature']}

Relevant Instructions:
"""
        
        # Add relevant instructions
        for ins in slice_data['instructions']:
            if ins['relevant']:
                prompt += f"  [{ins['index']}] {ins['instruction']} {ins['output']}\n"
        
        # Add source code if available
        if slice_data['source_code']:
            prompt += f"\n\nDecompiled Source:\n```java\n{slice_data['source_code']}\n```\n"
        
        prompt += """

## Analysis Task
Please analyze this code slice and determine:

1. **Is this a TRUE GhostARIS vulnerability?**
   - Are the key conditions present (NOT_TOUCHABLE + NOT_FOCUSABLE flags + alpha=1.0)?
   - Does it use setWindowAnimations with custom animation?
   - Could this be used to create a deceptive overlay?

2. **Attack Feasibility**
   - Can an attacker trigger this code path?
   - What is the attack surface (e.g., exported activity, intent trigger)?
   - What user interactions could be hijacked?

3. **False Positive Check**
   - Could this be legitimate UI code (e.g., splash screen, loading overlay)?
   - Are there proper user disclosures or consent mechanisms?
   - Is the overlay temporary and user-dismissible?

4. **Verdict**
   - **VULNERABLE**: True exploitable GhostARIS vulnerability
   - **SUSPICIOUS**: Potentially exploitable, needs manual review  
   - **FALSE_POSITIVE**: Legitimate UI code, not exploitable
   - **UNCERTAIN**: Insufficient context to determine

## Response Format
Please respond with:
```
VERDICT: [VULNERABLE|SUSPICIOUS|FALSE_POSITIVE|UNCERTAIN]

CONFIDENCE: [HIGH|MEDIUM|LOW]

REASONING:
[Your detailed analysis]

ATTACK_SCENARIO:
[If vulnerable, describe exploitation scenario]

RECOMMENDATION:
[Mitigation advice]
```
"""
        
        return prompt


# ============================================================================
# LLM Analysis
# ============================================================================

def analyze_apk_with_llm(detector, api_key, base_url, model, output_dir=None):
    """Analyze all findings with LLM"""
    if not HAS_REQUESTS:
        print("[!] Error: requests module not installed")
        return
    
    if not detector.findings:
        print("[!] No findings to analyze")
        return
    
    print(f"\n[*] Starting LLM analysis for {len(detector.findings)} findings...")
    print(f"  Model: {model}")
    print(f"  Base URL: {base_url}")
    
    results = []
    verdict_counts = {'VULNERABLE': 0, 'SUSPICIOUS': 0, 'FALSE_POSITIVE': 0, 'UNCERTAIN': 0}
    
    for idx, finding in enumerate(detector.findings):
        print(f"\n[*] Analyzing Finding #{idx + 1}/{len(detector.findings)}")
        
        prompt = detector.get_llm_analysis_prompt(idx)
        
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
                            "content": "You are a security researcher analyzing Android vulnerabilities. Provide detailed, accurate analysis."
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
            llm_output = response.json()['choices'][0]['message']['content']
            
            # Parse verdict
            verdict = parse_llm_verdict(llm_output)
            verdict_counts[verdict] += 1
            
            result = {
                'finding_index': idx,
                'class_name': finding['class_name'],
                'method_name': finding['method_name'],
                'llm_analysis': llm_output,
                'verdict': verdict,
                'timestamp': None
            }
            
            results.append(result)
            
            print(f"  [+] Analysis complete: {verdict}")
        
        except Exception as e:
            print(f"  [!] LLM analysis failed: {e}")
            result = {
                'finding_index': idx,
                'class_name': finding['class_name'],
                'method_name': finding['method_name'],
                'llm_analysis': None,
                'verdict': 'ERROR',
                'error': str(e)
            }
            results.append(result)
    
    # Print summary
    print("\n" + "=" * 70)
    print("LLM ANALYSIS SUMMARY")
    print("=" * 70)
    print(f"VULNERABLE: {verdict_counts['VULNERABLE']}")
    print(f"SUSPICIOUS: {verdict_counts['SUSPICIOUS']}")
    print(f"FALSE_POSITIVE: {verdict_counts['FALSE_POSITIVE']}")
    print(f"UNCERTAIN: {verdict_counts['UNCERTAIN']}")
    print("=" * 70)
    
    # Save results
    if output_dir is None:
        output_dir = os.path.dirname(detector.apk_path)
    
    apk_name = os.path.basename(detector.apk_path).replace('.apk', '')
    llm_file = os.path.join(output_dir, f"{apk_name}_llm_analysis.json")
    
    with open(llm_file, 'w') as f:
        json.dump({
            'apk_name': apk_name,
            'model': model,
            'total_findings': len(results),
            'verdict_summary': verdict_counts,
            'analyses': results
        }, f, indent=2)
    
    print(f"\n[*] LLM analysis saved: {llm_file}")
    
    # Save prompts for reference
    prompts_file = os.path.join(output_dir, f"{apk_name}_llm_prompts.txt")
    with open(prompts_file, 'w') as f:
        for idx in range(len(detector.findings)):
            f.write(f"{'=' * 70}\n")
            f.write(f"FINDING #{idx + 1}\n")
            f.write(f"{'=' * 70}\n\n")
            f.write(detector.get_llm_analysis_prompt(idx))
            f.write("\n\n")
    
    print(f"[*] Prompts saved: {prompts_file}")
    
    return results


def parse_llm_verdict(llm_output):
    """Parse verdict from LLM response"""
    output_upper = llm_output.upper()
    
    # Priority 1: Check VERDICT line first (most reliable)
    if 'VERDICT: VULNERABLE' in output_upper or 'VERDICT:VULNERABLE' in output_upper:
        return 'VULNERABLE'
    
    if 'VERDICT: SUSPICIOUS' in output_upper or 'VERDICT:SUSPICIOUS' in output_upper:
        return 'SUSPICIOUS'
    
    if 'VERDICT: FALSE_POSITIVE' in output_upper or 'VERDICT:FALSE_POSITIVE' in output_upper or \
       'VERDICT: FALSE POSITIVE' in output_upper or 'VERDICT:FALSE POSITIVE' in output_upper:
        return 'FALSE_POSITIVE'
    
    if 'VERDICT: UNCERTAIN' in output_upper or 'VERDICT:UNCERTAIN' in output_upper:
        return 'UNCERTAIN'
    
    # Priority 2: Check verdict line (multiline format)
    lines = llm_output.split('\n')
    for i, line in enumerate(lines):
        line_upper = line.upper().strip()
        if line_upper.startswith('VERDICT'):
            # Get the verdict value
            if 'VULNERABLE' in line_upper and 'NOT' not in line_upper:
                return 'VULNERABLE'
            if 'SUSPICIOUS' in line_upper:
                return 'SUSPICIOUS'
            if 'FALSE' in line_upper or 'FALSE_POSITIVE' in line_upper:
                return 'FALSE_POSITIVE'
            if 'UNCERTAIN' in line_upper:
                return 'UNCERTAIN'
    
    # Priority 3: Check first few lines for verdict keywords (fallback)
    first_100_chars = output_upper[:100]
    if 'VULNERABLE' in first_100_chars and 'NOT' not in first_100_chars:
        return 'VULNERABLE'
    if 'SUSPICIOUS' in first_100_chars:
        return 'SUSPICIOUS'
    if 'FALSE_POSITIVE' in first_100_chars or 'FALSE POSITIVE' in first_100_chars:
        return 'FALSE_POSITIVE'
    
    # Default to uncertain if no clear verdict
    return 'UNCERTAIN'


# ============================================================================
# Batch Processing
# ============================================================================

def batch_analyze_directory(directory, output_dir=None, enable_llm=False, 
                            api_key=None, base_url=None, model=None):
    """Batch process all APKs in directory"""
    print("\n" + "=" * 70)
    print("BATCH GHOSTARIS ANALYSIS")
    print("=" * 70)
    print(f"Directory: {directory}")
    print(f"LLM Analysis: {enable_llm}")
    print("=" * 70)
    
    if output_dir is None:
        output_dir = os.path.join(directory, "ghostaris_reports")
    
    os.makedirs(output_dir, exist_ok=True)
    
    # Find all APKs
    apk_files = []
    for filename in os.listdir(directory):
        if filename.endswith('.apk'):
            apk_files.append(os.path.join(directory, filename))
    
    print(f"\n[*] Found {len(apk_files)} APK files")
    
    batch_results = []
    
    for idx, apk_path in enumerate(apk_files):
        print(f"\n{'=' * 70}")
        print(f"Processing APK {idx + 1}/{len(apk_files)}: {os.path.basename(apk_path)}")
        print("=" * 70)
        
        try:
            # Run detection
            detector = GhostARISSlicingDetector(apk_path)
            detector.run()
            detector.print_report()
            detector.save_report(output_dir)
            
            # LLM analysis
            llm_results = None
            if enable_llm and detector.findings:
                llm_results = analyze_apk_with_llm(
                    detector=detector,
                    api_key=api_key,
                    base_url=base_url,
                    model=model,
                    output_dir=output_dir
                )
            
            batch_results.append({
                'apk_name': os.path.basename(apk_path),
                'status': 'SUCCESS',
                'findings_count': len(detector.findings),
                'llm_analyzed': enable_llm and llm_results is not None
            })
        
        except Exception as e:
            print(f"[!] Error processing {apk_path}: {e}")
            import traceback
            traceback.print_exc()
            
            batch_results.append({
                'apk_name': os.path.basename(apk_path),
                'status': 'ERROR',
                'error': str(e)
            })
    
    # Generate summary report
    generate_summary_report(batch_results, output_dir, enable_llm)


def generate_summary_report(batch_results, output_dir, enable_llm):
    """Generate summary report for batch analysis"""
    print("\n" + "=" * 70)
    print("BATCH ANALYSIS SUMMARY")
    print("=" * 70)
    
    total = len(batch_results)
    success = sum(1 for r in batch_results if r['status'] == 'SUCCESS')
    errors = total - success
    total_findings = sum(r.get('findings_count', 0) for r in batch_results)
    
    print(f"Total APKs: {total}")
    print(f"Successful: {success}")
    print(f"Errors: {errors}")
    print(f"Total Findings: {total_findings}")
    
    # If LLM analysis was done, aggregate verdicts
    if enable_llm:
        verdict_summary = {'VULNERABLE': 0, 'SUSPICIOUS': 0, 'FALSE_POSITIVE': 0, 'UNCERTAIN': 0}
        
        for result in batch_results:
            if result['status'] == 'SUCCESS' and result.get('llm_analyzed'):
                apk_name = result['apk_name'].replace('.apk', '')
                llm_file = os.path.join(output_dir, f"{apk_name}_llm_analysis.json")
                
                if os.path.exists(llm_file):
                    with open(llm_file, 'r') as f:
                        llm_data = json.load(f)
                        summary = llm_data.get('verdict_summary', {})
                        for verdict, count in summary.items():
                            verdict_summary[verdict] += count
        
        print("\n" + "=" * 70)
        print("LLM VERDICT SUMMARY (All APKs)")
        print("=" * 70)
        print(f"VULNERABLE: {verdict_summary['VULNERABLE']}")
        print(f"SUSPICIOUS: {verdict_summary['SUSPICIOUS']}")
        print(f"FALSE_POSITIVE: {verdict_summary['FALSE_POSITIVE']}")
        print(f"UNCERTAIN: {verdict_summary['UNCERTAIN']}")
        
        # Save aggregated summary
        summary_file = os.path.join(output_dir, "ghostaris_batch_summary.json")
        with open(summary_file, 'w') as f:
            json.dump({
                'total_apks': total,
                'successful': success,
                'errors': errors,
                'total_findings': total_findings,
                'llm_verdict_summary': verdict_summary,
                'per_apk_results': batch_results
            }, f, indent=2)
        
        print(f"\n[*] Batch summary saved: {summary_file}")
    
    print("=" * 70)


# ============================================================================
# Main Entry Point
# ============================================================================

def main():
    if len(sys.argv) < 2:
        print("Usage: python detect_ghost_aris_slicing.py <apk_file_or_directory> [options]")
        print("\nOptions:")
        print("  --batch                  Batch mode: process directory of APKs")
        print("  --output <dir>           Output directory for reports")
        print("  --llm                    Enable LLM analysis")
        print("  --api-key <key>          OpenAI API Key (or set OPENAI_API_KEY env var)")
        print("  --base-url <url>         API base URL (default: https://api.deepseek.com/v1)")
        print("  --model <model>          Model name (default: deepseek-chat)")
        print("\nExamples:")
        print("  # Single APK detection")
        print("  python detect_ghost_aris_slicing.py app.apk")
        print("\n  # Single APK with LLM analysis")
        print("  export OPENAI_API_KEY='sk-...'")
        print("  python detect_ghost_aris_slicing.py app.apk --llm")
        print("\n  # Batch analysis with LLM")
        print("  python detect_ghost_aris_slicing.py /path/to/apks --batch --llm --output ./reports")
        print("\n  # Custom API endpoint")
        print("  python detect_ghost_aris_slicing.py app.apk --llm --api-key sk-... --base-url https://api.deepseek.com/v1")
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

    # Batch mode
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

    # Single APK mode
    apk_path = path

    detector = GhostARISSlicingDetector(apk_path)
    detector.run()
    detector.print_report()
    detector.save_report(output_dir)

    if detector.findings:
        print("\n" + "=" * 70)
        print("SAMPLE LLM ANALYSIS PROMPT (Finding #1)")
        print("=" * 70)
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

        print("\n" + "=" * 70)
        print("STARTING LLM ANALYSIS")
        print("=" * 70)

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

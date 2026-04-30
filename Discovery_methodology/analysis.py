#!/usr/bin/env python3
"""
AOSP IPC Chain Discovery Framework
Goal: discover call chains from non-ONEWAY entry points to ONEWAY calls
Focus: handle Java→Native JNI boundaries
"""

import os, re, json, sys, argparse
from pathlib import Path
from collections import defaultdict, deque
from typing import Optional

try:
    import networkx as nx
    HAS_NX = True
except ImportError:
    HAS_NX = False
    print("[WARN] networkx not found, using built-in BFS")

try:
    from openai import OpenAI
    HAS_LLM = True
except ImportError:
    HAS_LLM = False


# ══════════════════════════════════════════════════════
#  PHASE 1 — AIDL Database Builder
# ══════════════════════════════════════════════════════

JAVA_PRIMITIVES = {
    'void','int','long','boolean','String','byte','char',
    'float','double','short','in','out','inout','List',
    'Map','IBinder','IInterface','CharSequence','Bundle',
    'ParcelFileDescriptor','PersistableBundle','Intent',
    'ComponentName','Rect','Point','Uri','Surface',
}

def parse_all_aidl(aosp_root: str, aidl_dirs: list = None) -> dict:
    """
    Scan all .aidl files and return:
    {
      "IFoo": {
        "path": str,
        "pkg":  "android.view",
        "iface_oneway": bool,
        "methods": [{"name": str, "oneway": bool}, ...]
      }
    }
    """
    db = {}
    iface_re = re.compile(r'(oneway\s+)?interface\s+(\w+)')
    pkg_re   = re.compile(r'^\s*package\s+([\w.]+)\s*;', re.MULTILINE)
    
    # Generic GUI AIDL scan scope
    scan_dirs = aidl_dirs or [
        "frameworks/base/core/java/android/view",
        "frameworks/base/core/java/android/window",
        "frameworks/base/core/java/android/app",
        "frameworks/base/core/java/com/android/internal/view",
        "frameworks/base/services/core/java/com/android/server/wm",
        "frameworks/native/libs/gui",
        "frameworks/native/services/inputflinger",
    ]
    # Match method declarations (supports annotations and generic return types)
    method_re = re.compile(
        r'(?m)^\s*(oneway\s+)?'
        r'(?:@\w+\s+)?'
        r'(?:[\w<>\[\].,\s]+?)\s+'
        r'(\w+)\s*'
        r'\([^;{]*?\)\s*'
        r'(?:throws\s+[\w,\s]+\s*)?\s*;'
    )

    candidate_paths = []
    for rel in scan_dirs:
        root = Path(aosp_root) / rel
        if root.exists() and root.is_dir():
            candidate_paths.extend(root.rglob("*.aidl"))

    # Fallback: if no files are found in configured dirs, scan globally
    if not candidate_paths:
        candidate_paths = list(Path(aosp_root).rglob("*.aidl"))

    for p in candidate_paths:
        try:
            src = p.read_text(errors='ignore')
        except Exception:
            continue

        # Strip comments
        src_clean = re.sub(r'//[^\n]*', '', src)
        src_clean = re.sub(r'/\*.*?\*/', '', src_clean, flags=re.DOTALL)

        m = iface_re.search(src_clean)
        if not m:
            continue

        iface_oneway = bool(m.group(1))
        iface_name   = m.group(2)

        pkg_m = pkg_re.search(src_clean)
        pkg   = pkg_m.group(1) if pkg_m else ""

        # Extract interface body
        body_start = src_clean.find('{', m.end())
        if body_start == -1:
            continue
        body = _extract_brace_body(src_clean, body_start)

        methods = []
        for mm in method_re.finditer(body):
            name = mm.group(2)
            if name in JAVA_PRIMITIVES or len(name) < 2:
                continue
            methods.append({
                "name":   name,
                "oneway": bool(mm.group(1)) or iface_oneway,
            })

        if methods:
            db[iface_name] = {
                "path":         str(p),
                "pkg":          pkg,
                "iface_oneway": iface_oneway,
                "methods":      methods,
            }

    return db


def get_oneway_set(db: dict) -> set:
    """Return all ONEWAY methods as a set of 'IFoo.bar'."""
    s = set()
    for iface, info in db.items():
        for m in info['methods']:
            if m['oneway']:
                s.add(f"{iface}.{m['name']}")
    return s


def get_entry_set(db: dict) -> set:
    """Return all non-ONEWAY methods as a set of 'IFoo.bar'."""
    s = set()
    for iface, info in db.items():
        for m in info['methods']:
            if not m['oneway']:
                s.add(f"{iface}.{m['name']}")
    return s


# ══════════════════════════════════════════════════════
#  PHASE 2 — Java Call Graph (source-level)
#  Pure Java-side taint analysis utilities are included here.
# ══════════════════════════════════════════════════════

JAVA_METHOD_DECL_RE = re.compile(
    r'(?:(?:public|private|protected|static|final|synchronized|'
    r'native|abstract|default|@Override)\s+)*'
    r'(?:[\w<>\[\].,\s]+?)\s+'
    r'(\w+)\s*\([^)]*\)\s*'
    r'(?:throws\s+[\w,\s]+\s*)?\{'
)

def build_java_callgraph(aosp_root: str,
                          focus_dirs: list) -> dict:
    """
    Return: { "ClassName.method": set(["callee1", "callee2", ...]) }
    Note: a callee may be a short name "methodName" or qualified "Class.method".
    """
    graph = defaultdict(set)
    call_re = re.compile(r'(?:(\w+)\s*\.\s*)?(\w+)\s*\(')

    search_roots = [
        os.path.join(aosp_root, d)
        for d in focus_dirs
        if os.path.isdir(os.path.join(aosp_root, d))
    ]

    for root_dir in search_roots:
        for p in Path(root_dir).rglob("*.java"):
            # Speed up filtering for GUI paths:
            if not p.name.endswith(".java"):
                continue
            if 'test' in str(p).lower():
                continue
            try:
                src = p.read_text(errors='ignore')
            except Exception:
                continue

            cls_m = re.search(r'(?:class|interface)\s+(\w+)', src)
            if not cls_m:
                continue
            cls_name = cls_m.group(1)

            # Analyze method by method
            for decl_m in JAVA_METHOD_DECL_RE.finditer(src):
                method_name = decl_m.group(1)
                if method_name in JAVA_PRIMITIVES:
                    continue

                caller = f"{cls_name}.{method_name}"
                body_start = src.rfind('{', decl_m.start(), decl_m.end())
                if body_start == -1:
                    continue
                body = _extract_brace_body(src, body_start, max_len=6000)

                for cm in call_re.finditer(body):
                    obj    = cm.group(1)  # may be None
                    callee = cm.group(2)
                    if callee in JAVA_PRIMITIVES or len(callee) < 3:
                        continue
                    if obj:
                        graph[caller].add(f"{obj}.{callee}")
                    graph[caller].add(callee)  # also keep short-name callee

    return dict(graph)


def build_java_callgraph_with_meta(aosp_root: str,
                                   focus_dirs: list,
                                   max_files: int = 3500) -> tuple:
    """
    Return:
      graph: { "Class.method": set(["callee", ...]) }
      meta:  {
        "Class.method": {
           "file": str,
           "line": int,
           "body": str,
           "callees": [str, ...]
        }
      }
    """
    graph = defaultdict(set)
    meta = {}
    call_re = re.compile(r'(?:(\w+)\s*\.\s*)?(\w+)\s*\(')
    java_noise = {
        'if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'throw',
        'synchronized', 'this', 'super', 'try', 'case'
    }

    search_roots = [
        os.path.join(aosp_root, d)
        for d in focus_dirs
        if os.path.isdir(os.path.join(aosp_root, d))
    ]

    file_count = 0
    gui_path_keywords = (
        "window", "view", "transition", "activity", "task", "input",
        "surface", "display", "pip", "overlay", "wm",
    )

    for root_dir in search_roots:
        for p in Path(root_dir).rglob("*.java"):
            if 'test' in str(p).lower():
                continue
            p_lower = str(p).lower()
            if not any(k in p_lower for k in gui_path_keywords):
                continue
            try:
                if p.stat().st_size > 1_500_000:
                    continue
            except Exception:
                continue
            try:
                src = p.read_text(errors='ignore')
            except Exception:
                continue

            file_count += 1
            if max_files > 0 and file_count > max_files:
                break

            cls_m = re.search(r'(?:class|interface)\s+(\w+)', src)
            if not cls_m:
                continue
            cls_name = cls_m.group(1)

            for decl_m in JAVA_METHOD_DECL_RE.finditer(src):
                method_name = decl_m.group(1)
                if method_name in JAVA_PRIMITIVES:
                    continue

                caller = f"{cls_name}.{method_name}"
                body_start = src.rfind('{', decl_m.start(), decl_m.end())
                if body_start == -1:
                    continue
                body = _extract_brace_body(src, body_start, max_len=8000)
                line_no = src.count('\n', 0, decl_m.start()) + 1

                local_callees = set()
                for cm in call_re.finditer(body):
                    obj = cm.group(1)
                    callee = cm.group(2)
                    if callee in JAVA_PRIMITIVES or len(callee) < 3:
                        continue
                    if callee in java_noise:
                        continue
                    if obj:
                        local_callees.add(f"{obj}.{callee}")
                    local_callees.add(callee)

                graph[caller] |= local_callees
                meta[caller] = {
                    "file": str(p),
                    "line": line_no,
                    "body": body,
                    "callees": sorted(local_callees),
                }

        if max_files > 0 and file_count > max_files:
            break

    return dict(graph), meta


def mine_generic_java_oneway_chains(java_cg: dict,
                                    oneway_set: set,
                                    max_upstream_depth: int = 6,
                                    max_chains: int = 200) -> dict:
    """
    Generic Java chain mining: trace upstream GUI callers from all ONEWAY sinks.
    """
    java_noise = {
        'if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'throw',
        'synchronized', 'this', 'super', 'try', 'case'
    }

    sink_by_short = defaultdict(list)
    for sink in oneway_set:
        sink_by_short[sink.split('.')[-1]].append(sink)

    reverse = defaultdict(set)
    for caller, callees in java_cg.items():
        for callee in callees:
            c_short = callee.split('.')[-1] if '.' in callee else callee
            if c_short in java_noise or len(c_short) < 3:
                continue
            reverse[c_short].add(caller)

    upstream_cache = {}
    def upstream_paths(start_node: str, depth: int) -> list:
        if start_node in upstream_cache:
            return upstream_cache[start_node]
        q = deque([(start_node, [start_node], {start_node})])
        out = []
        steps = 0
        max_steps = 500
        while q:
            curr_node, path, seen_path = q.popleft()
            steps += 1
            if steps > max_steps:
                out.append(path)
                continue
            if len(path) > depth + 1:
                out.append(path)
                continue
            curr_short = curr_node.split('.')[-1] if '.' in curr_node else curr_node
            preds = sorted(reverse.get(curr_short, []))
            if not preds:
                out.append(path)
                continue
            for p in preds[:10]:
                p_short = p.split('.')[-1] if '.' in p else p
                if p_short in java_noise or p in seen_path:
                    continue
                q.append((p, [p] + path, seen_path | {p}))
        upstream_cache[start_node] = out[:8]
        return upstream_cache[start_node]

    sink_callers = defaultdict(set)
    for caller, callees in java_cg.items():
        caller_short = caller.split('.')[-1]
        if caller_short in java_noise:
            continue
        for callee in callees:
            c_short = callee.split('.')[-1] if '.' in callee else callee
            if c_short in sink_by_short:
                for full_sink in sink_by_short[c_short]:
                    sink_callers[full_sink].add(caller)

    per_sink_buckets = {}
    per_sink_limit = 12
    per_sink_caller_limit = 20
    processed_sinks = 0
    total_sinks = len(sink_callers)
    for sink in sorted(sink_callers.keys()):
        sink_chains = []
        for caller in sorted(sink_callers[sink])[:per_sink_caller_limit]:
            ups = upstream_paths(caller, max_upstream_depth)
            if not ups:
                sink_chains.append([caller, sink])
            else:
                for up in ups:
                    sink_chains.append(up + [sink])
                    if len(sink_chains) >= per_sink_limit:
                        break
            if len(sink_chains) >= per_sink_limit:
                break
        if sink_chains:
            per_sink_buckets[sink] = sink_chains
        processed_sinks += 1
        if processed_sinks % 40 == 0:
            print(f"      [generic_java] processed sinks: {processed_sinks}/{total_sinks}", flush=True)

    # Round-robin across sinks to avoid early-cutoff bias
    chains = []
    sink_order = sorted(per_sink_buckets.keys())
    idx_map = {s: 0 for s in sink_order}
    while len(chains) < max_chains and sink_order:
        progressed = False
        for sink in list(sink_order):
            idx = idx_map[sink]
            bucket = per_sink_buckets[sink]
            if idx >= len(bucket):
                continue
            chains.append(bucket[idx])
            idx_map[sink] = idx + 1
            progressed = True
            if len(chains) >= max_chains:
                break
        if not progressed:
            break

    # Deduplicate
    dedup = []
    seen = set()
    for c in chains:
        key = ' -> '.join(c)
        if key in seen:
            continue
        seen.add(key)
        dedup.append(c)

    return {
        "summary": {
            "java_nodes": len(java_cg),
            "oneway_sinks": len(oneway_set),
            "generic_java_chains": len(dedup),
            "generic_java_sinks_with_callers": total_sinks,
            "generic_java_processed_sinks": processed_sinks,
        },
        "chains": dedup[:max_chains],
    }


def mine_generic_entry_to_oneway_java_chains(java_cg: dict,
                                             entry_set: set,
                                             oneway_set: set,
                                             max_depth: int = 8,
                                             max_steps_per_entry: int = 3000,
                                             max_chains: int = 300) -> dict:
    """
    Generic Java mining: backtrack from callers of all ONEWAY sinks until reaching
    any non-ONEWAY entry method. It does not use scenario/target keywords and
    relies only on entry_set and oneway_set.
    """
    java_noise = {
        'if', 'for', 'while', 'switch', 'catch', 'return', 'new', 'throw',
        'synchronized', 'this', 'super', 'try', 'case'
    }

    oneway_short = defaultdict(set)
    for s in oneway_set:
        oneway_short[s.split('.')[-1]].add(s)

    short_to_nodes = defaultdict(list)
    for node in java_cg.keys():
        if '.' in node:
            short_to_nodes[node.split('.')[-1]].append(node)

    def _chain_score(chain: list) -> tuple:
        if not chain:
            return (0, 0)
        sink = chain[-1]
        sink_name = sink.split('.')[-1] if '.' in sink else sink
        score = 0
        if sink_name.startswith('on'):
            score += 3
        if any(k in sink_name for k in ('Ready', 'Changed', 'Reported', 'Finished', 'Complete')):
            score += 2
        if 'listener' in sink.lower() or 'callback' in sink.lower():
            score += 1
        score += min(len(chain), 12) // 3
        return (score, len(chain))

    def _is_ready_sink(sink_full: str) -> bool:
        sink_name = sink_full.split('.')[-1] if '.' in sink_full else sink_full
        return sink_name.startswith('on') and ('Ready' in sink_name or 'Finished' in sink_name)

    def _expand_callees(curr: str) -> set:
        curr_short = curr.split('.')[-1] if '.' in curr else curr
        cands = set(java_cg.get(curr, set()))
        # Full alias expansion
        for alias in short_to_nodes.get(curr_short, []):
            cands |= set(java_cg.get(alias, set()))
        return cands

    entry_buckets = {}
    sorted_entries = sorted(entry_set)
    processed_entries = 0

    if len(sorted_entries) <= 40:
        per_entry_keep = max(4, min(16, max_chains // max(1, len(sorted_entries))))
    else:
        per_entry_keep = max(2, min(8, max_chains // 20 if max_chains >= 20 else 2))

    max_steps_per_entry = max(max_steps_per_entry, max_depth * 1300)
    per_sink_emit_limit = 2

    for entry in sorted_entries:
        method = entry.split('.', 1)[1]
        start_nodes = [n for n in java_cg if n.endswith(f'.{method}') or n == method]
        if not start_nodes:
            start_nodes = [method]

        local = []
        sink_emit_count = defaultdict(int)

        for start in start_nodes[:3]:
            queue = deque([(start, [entry, start])])
            visited = {start}
            steps = 0

            while queue and steps < max_steps_per_entry:
                curr, path = queue.popleft()
                steps += 1
                if len(path) > max_depth:
                    continue

                for callee in _expand_callees(curr):
                    c_short = callee.split('.')[-1] if '.' in callee else callee
                    if len(c_short) < 3 or c_short in java_noise:
                        continue

                    if c_short in oneway_short:
                        for sink_full in sorted(oneway_short[c_short]):
                            if sink_emit_count[sink_full] >= per_sink_emit_limit:
                                continue
                            local.append(path + [sink_full])
                            sink_emit_count[sink_full] += 1

                    next_nodes = [callee]
                    if '.' not in callee:
                        resolved = short_to_nodes.get(callee, [])
                        if resolved:
                            next_nodes = resolved[:50]
                    for nx in next_nodes:
                        if nx in visited:
                            continue
                        visited.add(nx)
                        queue.append((nx, path + [nx]))

        # Generic deep-search completion: if ready/finished sink coverage for the
        # current entry is insufficient, run extra exploration with a higher budget.
        if local:
            ready_sink_set = {c[-1] for c in local if c and _is_ready_sink(c[-1])}
            target_ready_sink_count = 3
            if len(ready_sink_set) < target_ready_sink_count:
                for start in start_nodes[:6]:
                    queue = deque([(start, [entry, start])])
                    visited = {start}
                    steps = 0
                    deep_max_steps = 22000
                    while queue and len(ready_sink_set) < target_ready_sink_count:
                        curr, path = queue.popleft()
                        steps += 1
                        if steps > deep_max_steps:
                            break
                        if len(path) > (max_depth + 6):
                            continue

                        for callee in _expand_callees(curr):
                            c_short = callee.split('.')[-1] if '.' in callee else callee
                            if len(c_short) < 3 or c_short in java_noise:
                                continue

                            if c_short in oneway_short:
                                for sink_full in sorted(oneway_short[c_short]):
                                    if not _is_ready_sink(sink_full):
                                        continue
                                    if sink_full in ready_sink_set:
                                        continue
                                    local.append(path + [sink_full])
                                    ready_sink_set.add(sink_full)
                                    if len(ready_sink_set) >= target_ready_sink_count:
                                        break

                            next_nodes = [callee]
                            if '.' not in callee:
                                resolved = short_to_nodes.get(callee, [])
                                if resolved:
                                    next_nodes = resolved[:60]
                            for nx in next_nodes:
                                if nx in visited:
                                    continue
                                visited.add(nx)
                                queue.append((nx, path + [nx]))

                        if len(ready_sink_set) >= target_ready_sink_count:
                            break

        if local:
            seen_local = set()
            dedup_local = []
            for c in local:
                key = ' -> '.join(c)
                if key in seen_local:
                    continue
                seen_local.add(key)
                dedup_local.append(c)
            dedup_local.sort(key=_chain_score, reverse=True)

            # Keep ready/finished sink diversity first, then fill by score.
            kept = []
            kept_keys = set()
            kept_ready_sinks = set()
            for c in dedup_local:
                if not c:
                    continue
                sink = c[-1]
                if not _is_ready_sink(sink):
                    continue
                if sink in kept_ready_sinks:
                    continue
                k = ' -> '.join(c)
                if k in kept_keys:
                    continue
                kept.append(c)
                kept_keys.add(k)
                kept_ready_sinks.add(sink)
                if len(kept) >= per_entry_keep:
                    break

            if len(kept) < per_entry_keep:
                for c in dedup_local:
                    k = ' -> '.join(c)
                    if k in kept_keys:
                        continue
                    kept.append(c)
                    kept_keys.add(k)
                    if len(kept) >= per_entry_keep:
                        break

            entry_buckets[entry] = kept

        processed_entries += 1
        if processed_entries % 60 == 0:
            print(f"      [entry_oneway_java] processed entries: {processed_entries}/{len(sorted_entries)}", flush=True)

    chains = []
    entry_order = sorted(entry_buckets.keys())
    idx_map = {e: 0 for e in entry_order}
    while len(chains) < max_chains and entry_order:
        progressed = False
        for e in entry_order:
            idx = idx_map[e]
            bucket = entry_buckets[e]
            if idx >= len(bucket):
                continue
            chains.append(bucket[idx])
            idx_map[e] = idx + 1
            progressed = True
            if len(chains) >= max_chains:
                break
        if not progressed:
            break

    seen = set()
    dedup = []
    for c in chains:
        k = ' -> '.join(c)
        if k in seen:
            continue
        seen.add(k)
        dedup.append(c)

    return {
        "summary": {
            "entry_methods": len(entry_set),
            "oneway_methods": len(oneway_set),
            "entries_with_chains": len(entry_buckets),
            "entry_to_oneway_chains": len(dedup),
        },
        "chains": dedup[:max_chains],
    }


def run_java_taint_analysis(java_cg: dict,
                            java_meta: dict,
                            max_depth: int = 10,
                            max_chains: int = 120) -> dict:
    """
    Lightweight Java taint analysis (source → sink):
    - source: method calls with state-mutation characteristics
    - sink:   method calls with async notification/callback characteristics
    """
    source_re = re.compile(
        r'(set|add|update|remove|enter|start|request|show|hide)\w*\s*\(',
        re.IGNORECASE,
    )
    sink_re = re.compile(
        r'(on\w+Changed|on\w+Ready|on\w+Reported|dispatch\w+|notify\w+)\s*\(',
        re.IGNORECASE,
    )

    source_nodes = set()
    sink_nodes = set()

    focus_name_hint = ("Window", "Activity", "Task", "Transition", "Surface", "Input", "Display", "View")

    for node, info in java_meta.items():
        body = info.get("body", "")
        short_name = node.split(".")[-1]
        if source_re.search(body) and any(h in node for h in focus_name_hint):
            source_nodes.add(node)
        if sink_re.search(body):
            sink_nodes.add(node)

    chains = []
    short_to_nodes = defaultdict(list)
    for n in java_cg:
        if "." in n:
            short_to_nodes[n.split(".")[-1]].append(n)

    def _expand_neighbors(curr: str) -> set:
        cands = set(java_cg.get(curr, set()))
        resolved = set()
        for c in cands:
            resolved.add(c)
            if "." not in c:
                matches = short_to_nodes.get(c, [])
                if matches:
                    resolved.update(matches[:8])
        return resolved

    for source in sorted(source_nodes)[:120]:
        queue = deque([(source, [source])])
        visited = {source}
        while queue and len(chains) < max_chains:
            curr, path = queue.popleft()
            if len(path) > max_depth:
                continue

            if curr in sink_nodes:
                chains.append(path)
                continue

            for nxt in _expand_neighbors(curr):
                if nxt in visited:
                    continue
                visited.add(nxt)
                queue.append((nxt, path + [nxt]))

    def _contains(chain: list, keyword: str) -> bool:
        kw = keyword.lower()
        return any(kw in node.lower() for node in chain)

    oneway_like = [c for c in chains if any("on" in n.lower() and "changed" in n.lower() for n in c)]

    return {
        "summary": {
            "source_methods": len(source_nodes),
            "sink_methods": len(sink_nodes),
            "taint_chains": len(chains),
            "oneway_like_chains": len(oneway_like),
        },
        "sources": sorted(source_nodes)[:120],
        "sinks": sorted(sink_nodes)[:120],
        "chains": chains[:max_chains],
        "oneway_like_chains": oneway_like[:60],
    }


# ══════════════════════════════════════════════════════
#  PHASE 3 — JNI Bridge Detection  ← Key module
#
#  Covers three JNI registration patterns:
#  1. Naming convention: Java_pkg_Class_method
#  2. Explicit RegisterNatives tables
#  3. AOSP-specific android_* function naming
# ══════════════════════════════════════════════════════

def build_jni_bridge(aosp_root: str,
                      jni_dirs: list = None,
                      java_dirs: list = None,
                      max_java_files: int = 1200,
                      max_native_files: int = 2000) -> dict:
    """
    Return: {
      "JavaClass.nativeMethod": {
                "native_func": "Java_android_view_ViewRootImpl_nativeDispatchKeyEvent",
                "source_file": "frameworks/base/core/jni/android_view_ViewRootImpl.cpp"
      }
    }
    """
    bridge = {}

    jni_search = jni_dirs or [
        "frameworks/base/core/jni",
        "frameworks/base/libs/hwui/jni",
        "frameworks/native/libs/gui",
    ]

    # Step A: collect native method declarations from Java side 
    native_java_methods = {}  # "ClassName.method" -> (pkg, cls, method)
    gui_java_keywords = ("window", "view", "surface", "input", "display", "transition", "activity", "task")
    java_search_roots = [
        os.path.join(aosp_root, d)
        for d in (java_dirs or [])
        if os.path.isdir(os.path.join(aosp_root, d))
    ]
    if not java_search_roots:
        java_search_roots = [aosp_root]

    java_file_count = 0
    for root in java_search_roots:
        for p in Path(root).rglob("*.java"):
            if not any(k in str(p).lower() for k in gui_java_keywords):
                continue
            java_file_count += 1
            if max_java_files > 0 and java_file_count > max_java_files:
                break

            try:
                src = p.read_text(errors='ignore')
            except Exception:
                continue
            if 'native ' not in src:
                continue

            cls_m = re.search(r'(?:class|interface)\s+(\w+)', src)
            if not cls_m:
                continue
            cls = cls_m.group(1)

            pkg_m = re.search(r'^\s*package\s+([\w.]+)\s*;', src, re.MULTILINE)
            pkg = pkg_m.group(1) if pkg_m else ""

            for nm in re.finditer(
                r'(?:private|public|protected|static)?\s*native\s+'
                r'(?:[\w<>\[\].,\s]+?)\s+(\w+)\s*\(',
                src
            ):
                method = nm.group(1)
                key = f"{cls}.{method}"
                native_java_methods[key] = (pkg, cls, method)
                jni_func = "Java_" + pkg.replace('.', '_') + "_" + cls + "_" + method
                bridge[key] = {"native_func": jni_func, "source_file": None}

        if max_java_files > 0 and java_file_count > max_java_files:
            break

    # Step B: verify function existence in native code and detect RegisterNatives mappings
    gui_native_keywords = ("surface", "input", "window", "view", "display", "transition", "composer")
    native_file_count = 0

    for root_dir_rel in jni_search:
        root_dir = os.path.join(aosp_root, root_dir_rel)
        if not os.path.isdir(root_dir):
            continue

        for p in Path(root_dir).rglob("*.cpp"):
            if not any(k in str(p).lower() for k in gui_native_keywords):
                continue
            native_file_count += 1
            if max_native_files > 0 and native_file_count > max_native_files:
                break
            try:
                src = p.read_text(errors='ignore')
            except Exception:
                continue

            # Pattern 1: verify naming-convention function exists
            for key, info in bridge.items():
                func_name = info['native_func']
                if func_name in src and info['source_file'] is None:
                    bridge[key]['source_file'] = str(p)

            # Pattern 2: RegisterNatives table
            # Format: {"methodName", "(sig)Lret;", (void*)cpp_func}
            reg_pattern = re.compile(
                r'\{"(\w+)"\s*,\s*"[^"]+"\s*,\s*\(void\*\)\s*(\w+)\s*\}'
            )
            for rm in reg_pattern.finditer(src):
                java_name  = rm.group(1)
                cpp_func   = rm.group(2)
                # Try matching known native methods
                for key, (pkg, cls, method) in native_java_methods.items():
                    if method == java_name:
                        bridge[key] = {
                            "native_func": cpp_func,
                            "source_file": str(p)
                        }

            # Pattern 3: AOSP android_* naming convention (non-standard JNI)
            for am in re.finditer(
                r'(android_\w+)\s*\([^)]*JNIEnv[^)]*\)',
                src
            ):
                func_name = am.group(1)
                # Try inferring Java class/method from function name
                parts = func_name.split('_')
                if len(parts) >= 3:
                    method_part = parts[-1]
                    # Strip native prefix
                    if method_part.startswith('native'):
                        if len(method_part) > 6:
                            method_part = method_part[6].lower() + method_part[7:]
                        else:
                            method_part = ""
                    if method_part:
                        for key in native_java_methods:
                            if key.endswith(f'.{method_part}') or \
                               key.endswith(f'.{method_part[0].upper()+method_part[1:]}'):
                                if bridge.get(key, {}).get('source_file') is None:
                                    bridge[key] = {
                                        "native_func": func_name,
                                        "source_file": str(p)
                                    }

        if max_native_files > 0 and native_file_count > max_native_files:
            break

    return bridge


# ══════════════════════════════════════════════════════
#  PHASE 4 — Native Call Graph + ONEWAY Call Detection
# ══════════════════════════════════════════════════════

def build_native_callgraph_and_find_oneway(
        aosp_root: str,
        oneway_set: set,
        native_dirs: list) -> tuple:
    """
      Return:
      native_cg:  { "Namespace::Class::func": set(["callee1", ...]) }
      oneway_sites: { "Namespace::Class::func": ["IFoo.bar", ...] }
      — native functions that directly call ONEWAY methods
    """
    native_cg    = defaultdict(set)
    oneway_sites = defaultdict(list)

    CPP_KEYWORDS = {
        'if', 'for', 'while', 'switch', 'return', 'catch', 'sizeof', 'new', 'delete',
        'reinterpret_cast', 'static_cast', 'dynamic_cast', 'const_cast', 'do', 'case'
    }

    # ONEWAY short method name → fully qualified name
    oneway_short = {}
    for ow in oneway_set:
        short = ow.split('.')[-1]
        oneway_short[short] = ow

    # Native function definition pattern (C++)
    func_def_re = re.compile(
        r'(?:^|\n)'
        r'(?:(?:static|virtual|override|inline|explicit)\s+)*'
        r'(?:[\w:*&<>\s]+?)\s+'
        r'([\w:]+)\s*'          # function name (may include namespace::Class::)
        r'\([^)]*\)\s*'
        r'(?:const\s*|noexcept\s*|override\s*)*\{'
    )
    # Call patterns: obj->method( or obj.method( or ::method(
    call_re = re.compile(r'(?:->|\.|::)(\w+)\s*\(')

    for root_dir_rel in native_dirs:
        root_dir = os.path.join(aosp_root, root_dir_rel)
        if not os.path.isdir(root_dir):
            continue

        for ext in ['*.cpp', '*.cc', '*.c']:
            for p in Path(root_dir).rglob(ext):
                try:
                    src = p.read_text(errors='ignore')
                except Exception:
                    continue

                for func_m in func_def_re.finditer(src):
                    func_name = func_m.group(1)
                    if len(func_name) < 3 or func_name in JAVA_PRIMITIVES:
                        continue
                    if func_name in CPP_KEYWORDS or func_name.startswith('operator'):
                        continue

                    body_start = src.find('{', func_m.end() - 1)
                    if body_start == -1:
                        continue
                    body = _extract_brace_body(src, body_start, max_len=4000)

                    for cm in call_re.finditer(body):
                        callee = cm.group(1)
                        if len(callee) < 3:
                            continue
                        if callee in CPP_KEYWORDS:
                            continue
                        native_cg[func_name].add(callee)

                        # Check whether this is an ONEWAY target
                        if callee in oneway_short:
                            oneway_sites[func_name].append(oneway_short[callee])

    return dict(native_cg), dict(oneway_sites)


# ══════════════════════════════════════════════════════
#  PHASE 5 — Chain Synthesis (BFS)
#  Merge Java CG + JNI bridge + Native CG
# ══════════════════════════════════════════════════════

def find_chains(java_cg:      dict,
                entry_set:    set,
                oneway_set:   set,
                jni_bridge:   dict,
                native_cg:    dict,
                oneway_sites: dict,
                max_depth: int = 10,
                max_chains: int = 50) -> list:
    """
    Use BFS to find chains from non-ONEWAY entries to ONEWAY calls.
    JNI boundary nodes are labeled as [JNI]func_name.
    """
    chains = []

    # Build reverse index: short_name → [qualified_name]
    short_to_q = defaultdict(list)
    for node in java_cg:
        if '.' in node:
            short_to_q[node.split('.')[-1]].append(node)

    oneway_short = defaultdict(set)
    for k in oneway_set:
        oneway_short[k.split('.')[-1]].add(k)

    def _chain_score(chain: list) -> tuple:
        if not chain:
            return (0, 0)
        sink = chain[-1]
        sink_name = sink.split('.')[-1] if '.' in sink else sink
        sink_lower = sink_name.lower()

        score = 0
        # Prefer typical asynchronous callback sinks
        if sink_name.startswith('on'):
            score += 4
        if any(k in sink_name for k in ('Ready', 'Changed', 'Reported', 'Finished', 'Complete')):
            score += 3
        if 'listener' in sink.lower() or 'callback' in sink.lower():
            score += 2

        # Penalize noisy generic verb sinks
        if sink_lower in {'close', 'dispose', 'write', 'error', 'remove', 'setstate'}:
            score -= 4
        if any(k in sink_lower for k in ('close', 'dispose', 'write', 'error')):
            score -= 2

        # Slightly favor more complete medium/long paths
        score += min(len(chain), 12) // 3

        return (score, len(chain))

    def _is_ready_sink(sink_full: str) -> bool:
        sink_name = sink_full.split('.')[-1] if '.' in sink_full else sink_full
        return sink_name.startswith('on') and ('Ready' in sink_name or 'Finished' in sink_name)

    # JNI method short-name index
    jni_short_to_key = {}
    for key, info in jni_bridge.items():
        short = key.split('.')[-1]
        jni_short_to_key[short] = (key, info['native_func'])

    # Native layer: functions that can reach oneway (BFS precomputation)
    native_can_reach_oneway = set(oneway_sites.keys())
    changed = True
    while changed:
        changed = False
        for func, callees in native_cg.items():
            if func not in native_can_reach_oneway:
                if any(c in native_can_reach_oneway for c in callees):
                    native_can_reach_oneway.add(func)
                    changed = True

    # Main BFS: mine per-entry buckets, then merge fairly to avoid global truncation bias
    entry_buckets = {}
    sorted_entries = sorted(entry_set)
    processed_entries = 0

    if len(sorted_entries) <= 40:
        per_entry_limit = max(4, min(16, max_chains // max(1, len(sorted_entries))))
    else:
        per_entry_limit = max(2, min(8, max_chains // 20 if max_chains >= 20 else 2))
    local_candidate_limit = max(per_entry_limit * 20, 160)

    for entry in sorted_entries:
        local_chains = []
        sink_emit_count = defaultdict(int)
        per_sink_emit_limit = 1
        iface, method = entry.split('.', 1)

        # Find Java nodes implementing this interface method
        start_nodes = [
            n for n in java_cg
            if n.endswith(f'.{method}') or n == method
        ]
        if not start_nodes:
            start_nodes = [method]

        for start in start_nodes[:4]:  # Limit to at most 4 implementations per entry
            queue   = deque([(start, [entry, start])])
            visited = {start}

            while queue and len(local_chains) < local_candidate_limit:
                curr, path = queue.popleft()
                if len(path) > max_depth:
                    continue

                curr_short = curr.split('.')[-1] if '.' in curr else curr

                # Get Java-side callees
                callees = set(java_cg.get(curr, set()))
                for qn in short_to_q.get(curr_short, []):
                    callees |= set(java_cg.get(qn, set()))

                for callee in callees:
                    c_short = callee.split('.')[-1] if '.' in callee else callee

                    # ① Directly reach ONEWAY targets (short names may map to multiple methods)
                    if c_short in oneway_short:
                        for sink_full in sorted(oneway_short[c_short])[:6]:
                            if sink_emit_count[sink_full] >= per_sink_emit_limit:
                                continue
                            local_chains.append(path + [sink_full])
                            sink_emit_count[sink_full] += 1
                            if len(local_chains) >= local_candidate_limit:
                                break
                        if len(local_chains) >= local_candidate_limit:
                            break
                        # Do not continue early; preserve chances for deeper exploration.

                    # ② Cross JNI boundary
                    if c_short in jni_short_to_key:
                        java_key, native_func = jni_short_to_key[c_short]
                        jni_label = f"[JNI]{native_func}"

                        # Native function directly calls ONEWAY
                        if native_func in oneway_sites:
                            for ow in oneway_sites[native_func]:
                                local_chains.append(path + [jni_label, ow])
                                if len(local_chains) >= local_candidate_limit:
                                    break

                        # Native function indirectly reaches ONEWAY
                        elif native_func in native_can_reach_oneway:
                            # Run a second BFS in native CG
                            native_chain = _native_bfs(
                                native_func, native_cg, oneway_sites, max_depth=6
                            )
                            for nc in native_chain:
                                local_chains.append(path + [jni_label] + nc)
                                if len(local_chains) >= local_candidate_limit:
                                    break
                        continue

                    # ③ Continue Java-layer BFS
                    if callee not in visited:
                        visited.add(callee)
                        queue.append((callee, path + [callee]))

                if len(local_chains) >= local_candidate_limit:
                    break

            if len(local_chains) >= local_candidate_limit:
                break

        # Generic enhancement: ensure multiple distinct *Ready sinks per entry.
        if local_chains:
            ready_sink_set = {c[-1] for c in local_chains if c and _is_ready_sink(c[-1])}
            target_ready_sink_count = 3
            if len(ready_sink_set) < target_ready_sink_count:
                for start in start_nodes[:4]:
                    queue = deque([(start, [entry, start])])
                    visited = {start}
                    steps = 0
                    max_steps = 5000
                    while queue and len(ready_sink_set) < target_ready_sink_count:
                        curr, path = queue.popleft()
                        steps += 1
                        if steps > max_steps or len(path) > (max_depth + 2):
                            continue

                        curr_short = curr.split('.')[-1] if '.' in curr else curr
                        callees = set(java_cg.get(curr, set()))
                        for qn in short_to_q.get(curr_short, []):
                            callees |= set(java_cg.get(qn, set()))

                        for callee in callees:
                            c_short = callee.split('.')[-1] if '.' in callee else callee
                            if c_short in oneway_short:
                                for sink_full in sorted(oneway_short[c_short]):
                                    if _is_ready_sink(sink_full) and sink_full not in ready_sink_set:
                                        local_chains.append(path + [sink_full])
                                        ready_sink_set.add(sink_full)
                                        if len(ready_sink_set) >= target_ready_sink_count:
                                            break
                            if len(ready_sink_set) >= target_ready_sink_count:
                                break
                            if callee not in visited:
                                visited.add(callee)
                                queue.append((callee, path + [callee]))
                    if len(ready_sink_set) >= target_ready_sink_count:
                        break

        if local_chains:
            dedup_local = []
            seen_local = set()
            for c in local_chains:
                k = " -> ".join(c)
                if k in seen_local:
                    continue
                seen_local.add(k)
                dedup_local.append(c)
            if dedup_local:
                dedup_local.sort(key=_chain_score, reverse=True)
                entry_buckets[entry] = dedup_local[:per_entry_limit]

        processed_entries += 1
        if processed_entries % 60 == 0:
            print(f"      [find_chains] processed entries: {processed_entries}/{len(sorted_entries)}", flush=True)

    # Round-robin merge of entry buckets
    entry_order = sorted(entry_buckets.keys())
    idx_map = {e: 0 for e in entry_order}
    while len(chains) < max_chains and entry_order:
        progressed = False
        for e in entry_order:
            idx = idx_map[e]
            bucket = entry_buckets[e]
            if idx >= len(bucket):
                continue
            chains.append(bucket[idx])
            idx_map[e] = idx + 1
            progressed = True
            if len(chains) >= max_chains:
                break
        if not progressed:
            break

    return chains


def _native_bfs(start: str,
                native_cg: dict,
                oneway_sites: dict,
                max_depth: int = 6) -> list:
    """BFS in native call graph and return paths reaching ONEWAY calls."""
    results = []
    queue   = deque([(start, [start])])
    visited = {start}

    while queue:
        curr, path = queue.popleft()
        if len(path) > max_depth:
            continue

        if curr in oneway_sites:
            for ow in oneway_sites[curr]:
                results.append(path + [ow])
            continue

        for callee in native_cg.get(curr, set()):
            if callee not in visited:
                visited.add(callee)
                queue.append((callee, path + [callee]))

    return results[:5]  # At most 5 paths per native entry


def query_entry_to_sink_chains(java_cg: dict,
                               entry_set: set,
                               oneway_set: set,
                               query_entry: str,
                               query_sink: str,
                               max_depth: int = 16,
                               max_results: int = 20) -> dict:
    """
    Generic targeted query: given entry/sink strings, perform deep search to
    validate whether chains exist.
    - query_entry: full entry name or substring (e.g., IFooService.startTask)
    - query_sink:  full oneway name (e.g., IBarCallback.onTaskChanged)
    """
    short_to_nodes = defaultdict(list)
    for node in java_cg:
        if '.' in node:
            short_to_nodes[node.split('.')[-1]].append(node)

    oneway_by_short = defaultdict(set)
    for s in oneway_set:
        oneway_by_short[s.split('.')[-1]].add(s)

    qe = (query_entry or '').strip().lower()
    qs = (query_sink or '').strip()
    qs_short = qs.split('.')[-1] if qs else ''

    matched_entries = [e for e in sorted(entry_set) if qe and qe in e.lower()]
    if not matched_entries and query_entry in entry_set:
        matched_entries = [query_entry]

    chains = []
    for entry in matched_entries[:8]:
        method = entry.split('.', 1)[1] if '.' in entry else entry
        starts = [n for n in java_cg if n.endswith(f'.{method}') or n == method]
        if not starts:
            starts = [method]

        for start in starts[:6]:
            queue = deque([(start, [entry, start])])
            visited = {start}
            steps = 0
            max_steps = 250000

            while queue and len(chains) < max_results:
                curr, path = queue.popleft()
                steps += 1
                if steps > max_steps:
                    break
                if len(path) > max_depth:
                    continue

                curr_short = curr.split('.')[-1] if '.' in curr else curr
                callees = set(java_cg.get(curr, set()))
                for alias in short_to_nodes.get(curr_short, []):
                    callees |= set(java_cg.get(alias, set()))

                for callee in callees:
                    c_short = callee.split('.')[-1] if '.' in callee else callee
                    if c_short == qs_short and qs in oneway_by_short.get(c_short, set()):
                        chains.append(path + [qs])
                        if len(chains) >= max_results:
                            break

                    next_nodes = [callee]
                    if '.' not in callee:
                        resolved = short_to_nodes.get(callee, [])
                        if resolved:
                            next_nodes = resolved[:30]
                    for nx in next_nodes:
                        if nx in visited:
                            continue
                        visited.add(nx)
                        queue.append((nx, path + [nx]))

                if len(chains) >= max_results:
                    break

            if len(chains) >= max_results:
                break

    dedup = []
    seen = set()
    for c in chains:
        k = ' -> '.join(c)
        if k in seen:
            continue
        seen.add(k)
        dedup.append(c)

    return {
        "summary": {
            "query_entry": query_entry,
            "query_sink": query_sink,
            "matched_entries": len(matched_entries),
            "chains": len(dedup),
        },
        "chains": dedup[:max_results],
    }


def mine_generic_native_oneway_chains(native_cg: dict,
                                      oneway_sites: dict,
                                      max_upstream_depth: int = 3,
                                      max_chains: int = 120) -> dict:
    """
    Generic native chain mining: uniformly trace callers for all oneway sinks,
    without targeting any specific vulnerability scenario.
    """
    reverse_by_short = defaultdict(set)
    for caller, callees in native_cg.items():
        for callee in callees:
            c_short = callee.split("::")[-1]
            reverse_by_short[c_short].add(caller)

    def _upstream_paths(start_full: str, depth: int = 3) -> list:
        start_short = start_full.split("::")[-1]
        q = deque([(start_short, [start_full])])
        out = []
        visited = {start_short}
        while q:
            curr_short, path = q.popleft()
            if len(path) > depth + 1:
                out.append(path)
                continue
            preds = sorted(reverse_by_short.get(curr_short, []))
            if not preds:
                out.append(path)
                continue
            for p in preds[:6]:
                p_short = p.split("::")[-1]
                if p_short in visited:
                    continue
                visited.add(p_short)
                q.append((p_short, [p] + path))
        return out[:8]

    chains = []
    sinks = defaultdict(int)
    for caller_full, targets in oneway_sites.items():
        for target in targets:
            sinks[target] += 1
            upstream = _upstream_paths(caller_full, depth=max_upstream_depth)
            if not upstream:
                chains.append([caller_full, target])
            else:
                for up in upstream:
                    chains.append(up + [target])
            if len(chains) >= max_chains:
                break
        if len(chains) >= max_chains:
            break

    # Deduplicate
    dedup = []
    seen = set()
    for c in chains:
        key = " -> ".join(c)
        if key in seen:
            continue
        seen.add(key)
        dedup.append(c)

    return {
        "summary": {
            "oneway_callers": len(oneway_sites),
            "unique_sinks": len(sinks),
            "generic_native_chains": len(dedup),
        },
        "sinks": sorted(sinks.keys()),
        "chains": dedup[:max_chains],
    }


# ══════════════════════════════════════════════════════
#  PHASE 6 — LLM Agent + Prompts
# ══════════════════════════════════════════════════════

# ─── Prompt A: Interface prioritization ─────────────────────────
PROMPT_PRIORITIZE_INTERFACES = """\
You are a security researcher analyzing Android Binder IPC interfaces for \
state desynchronization risks caused by asynchronous callback delivery failures.

## Attack Model
An oversized Binder payload may cause a ONEWAY transaction to fail silently. \
If a non-ONEWAY call mutates shared state BEFORE dispatching a ONEWAY callback, \
callback failure leaves the system in an inconsistent state exploitable for \
state confusion, stale observers, or policy bypass.

## Task
From the following non-ONEWAY AIDL interfaces, select the TOP 15 most promising \
attack entry points. Prioritize:
1. Window / activity / transition management interfaces
2. Methods triggering complex state transitions or cross-component coordination
3. Methods that accept large Parcelable inputs (Bundle, String[], byte[])
4. Methods reachable by a normal unprivileged app (no system UID required)
5. Methods likely to chain into downstream asynchronous callbacks

## Output Format (strict JSON)
{{
    "selected": [
        {{
            "interface": "IExampleManager",
            "method": "updateState",
      "priority": "HIGH",
            "large_input_param": "Bundle payload",
      "reason": "one sentence",
            "expected_oneway_target": "IExampleCallback.onStateChanged"
        }}
  ]
}}

## Interfaces to Analyze
{interface_list}
"""

# ─── Prompt B: Chain feasibility evaluation ─────────────────────────
PROMPT_EVALUATE_CHAIN = """\
You are evaluating a candidate Android IPC call chain for Binder overflow \
state desynchronization attacks.

## Attack Model
1. Attacker calls non-ONEWAY Binder method with oversized payload
2. Server-side code executes state changes
3. Server dispatches a ONEWAY callback — this FAILS due to Binder buffer overflow
4. Inconsistent state: server believes callback was delivered; client state diverges

## Chain Under Evaluation
Entry (non-ONEWAY): {entry}
Full path:          {path}
Terminal (ONEWAY):  {terminal}

## Evaluation Questions
1. Is there a parameter at the entry point that can carry large data \
    (e.g., String, Bundle, byte[], IBinder list)?
2. Are the intermediate steps free of conflicting conditions that would \
   prevent reaching the terminal ONEWAY call?
3. Would failure of the terminal ONEWAY call produce an observable inconsistency?
4. Is this chain reachable from a normal app without system/root permissions?

## Output (strict JSON)
{{
  "feasible": true,
  "confidence": "HIGH",
    "large_payload_param": "Bundle requestData at entry method",
    "inconsistent_state_desc": "observer state is stale after async callback loss",
  "reachability": "normal_app | adb_shell | system_only",
  "conflicting_conditions": "none | describe if any",
  "poc_sketch": "one sentence describing minimal PoC"
}}
"""

# ─── Prompt C: Native function filtering ────────────────────────
PROMPT_FILTER_NATIVE = """\
You are analyzing Android native services \
for IPC vulnerability research.

## Context
The following native C++ functions each call a ONEWAY Binder method. \
We want to find functions where:
- A large data input can be injected (structured transaction data, metadata, payload buffers)
- The ONEWAY call carries critical state synchronization information
- Failure of the ONEWAY call causes client-server state divergence

## Functions to Analyze
{function_list}

## Output (strict JSON, top 8 only)
{{
  "selected": [
        {{
            "native_function": "Namespace::Service::dispatchStateChanged",
            "oneway_target": "IExampleListener.onStateChanged",
            "trigger": "state update callback",
            "large_input_vector": "transaction payload metadata",
            "state_on_failure": "listener-visible state remains stale",
      "priority": "HIGH"
        }}
  ]
}}

## Functions
{function_list}
"""

# ─── Prompt D: Cross-language chain description ─────────────
PROMPT_DESCRIBE_CROSS_LANGUAGE_CHAIN = """\
You are writing a security research paper section describing a cross-language \
(Java → JNI → Native) Binder IPC attack chain.

## Chain
{chain_json}

Write a concise (3-5 sentence) technical description of this chain suitable \
for a security paper. Include: entry point, data flow across JNI, the ONEWAY \
call site, and the resulting inconsistent state. Be precise and technical.
"""


class LLMAgent:
    def __init__(self, api_key: str = None,
                 model: str = " ",
                 base_url: str = None):
        if not HAS_LLM:
            raise ImportError("pip install openai")
        kwargs = {"api_key": api_key or os.environ.get("OPENAI_API_KEY", " ")}
        if base_url:
            kwargs["base_url"] = base_url
        self.client = OpenAI(**kwargs)
        self.model  = model

    def _call(self, prompt: str, json_mode: bool = True) -> str:
        kwargs = {
            "model":    self.model,
            "messages": [{"role": "user", "content": prompt}],
        }
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}
        resp = self.client.chat.completions.create(**kwargs)
        return resp.choices[0].message.content

    def prioritize_interfaces(self, aidl_db: dict) -> list:
        lines = []
        for iface, info in aidl_db.items():
            if info['iface_oneway']:
                continue
            methods = [m['name'] for m in info['methods'] if not m['oneway']]
            if not methods:
                continue
            lines.append(f"  {info['pkg']}.{iface}: {', '.join(methods[:6])}")

        prompt = PROMPT_PRIORITIZE_INTERFACES.format(
            interface_list="\n".join(lines[:120])
        )
        try:
            raw = self._call(prompt)
            data = json.loads(raw)
            return data.get('selected', data) if isinstance(data, dict) else data
        except Exception as e:
            print(f"[WARN] LLM prioritize failed: {e}")
            return []

    def evaluate_chain(self, chain: list) -> dict:
        if len(chain) < 2:
            return {"feasible": False, "confidence": "LOW"}
        prompt = PROMPT_EVALUATE_CHAIN.format(
            entry    = chain[0],
            path     = " → ".join(chain),
            terminal = chain[-1],
        )
        try:
            return json.loads(self._call(prompt))
        except Exception:
            return {"feasible": False, "confidence": "LOW"}

    def filter_native_functions(self, oneway_sites: dict,
                                 native_cg: dict) -> list:
        lines = []
        for func, targets in oneway_sites.items():
            callers = [k for k, v in native_cg.items() if func in v]
            lines.append(
                f"  {func}\n"
                f"    → ONEWAY calls: {', '.join(targets)}\n"
                f"    ← Called by: {', '.join(callers[:3])}"
            )

        prompt = PROMPT_FILTER_NATIVE.format(
            function_list="\n".join(lines[:40])
        )
        try:
            raw  = self._call(prompt)
            data = json.loads(raw)
            return data.get('selected', data) if isinstance(data, dict) else data
        except Exception as e:
            print(f"[WARN] LLM native filter failed: {e}")
            return []


# ══════════════════════════════════════════════════════
#  Utilities
# ══════════════════════════════════════════════════════

def _extract_brace_body(src: str, start: int,
                         max_len: int = 8000) -> str:
    """Extract the brace-matched body starting at the given start index."""
    if start >= len(src) or src[start] != '{':
        return ""
    depth = 0
    end   = start
    for i, c in enumerate(src[start:start + max_len]):
        if c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                end = start + i + 1
                break
    return src[start:end]


def print_chain(chain: list, eval_result: dict = None):
    print("  " + " → ".join(chain))
    if eval_result:
        conf = eval_result.get('confidence', '?')
        poc  = eval_result.get('poc_sketch', '')
        state = eval_result.get('inconsistent_state_desc', '')
        print(f"  Confidence: {conf}  |  Reachability: {eval_result.get('reachability','?')}")
        if state:
            print(f"  State inconsistency: {state[:100]}")
        if poc:
            print(f"  PoC sketch: {poc[:120]}")
    print()


# ══════════════════════════════════════════════════════
#  Main
# ══════════════════════════════════════════════════════

def main():
    # Optional local key placeholder. Keep blank to use CLI args or environment variables.
    # Example: DEEPSEEK_API_KEY_LOCAL = "sk-xxxx"

    ap = argparse.ArgumentParser()
    ap.add_argument("--aosp-root", default="/home/aosp")
    ap.add_argument("--aidl-dirs", nargs="+", default=[
        "frameworks/base/core/java/android/view",
        "frameworks/base/core/java/android/window",
        "frameworks/base/core/java/android/app",
        "frameworks/base/core/java/com/android/internal/view",
        "frameworks/base/services/core/java/com/android/server/wm",
        "frameworks/native/libs/gui",
        "frameworks/native/services/inputflinger",
    ])
    ap.add_argument("--java-dirs", nargs="+", default=[
        "frameworks/base/services/core/java/com/android/server/wm",
        "frameworks/base/services/core/java/com/android/server/am",
        "frameworks/base/core/java/android/view",
        "frameworks/base/core/java/android/app",
        "frameworks/base/libs/WindowManager",
    ])
    ap.add_argument("--native-dirs", nargs="+", default=[
        "frameworks/native/services/surfaceflinger",
        "frameworks/base/core/jni",
        "frameworks/native/libs/gui",
        "frameworks/native/libs/input",
    ])
    ap.add_argument("--llm-provider", default="deepseek", choices=["deepseek", "openai"],
                    help="LLM provider: deepseek or openai")
    ap.add_argument("--llm-key",   default=" ",
                    help="General API key (used by openai provider)")
    ap.add_argument("--deepseek-key", default=" ",
                    help="DeepSeek API key; can also be provided via DEEPSEEK_API_KEY")
    ap.add_argument("--llm-model", default=" ",
                    help="LLM model name")
    ap.add_argument("--llm-base-url", default=None,
                    help="Custom API endpoint")
    ap.add_argument("--max-java-files", type=int, default=3500,
                    help="Phase 2 Java scan file limit (0 means unlimited)")
    ap.add_argument("--max-chains", type=int, default=100)
    ap.add_argument("--max-generic-chains", type=int, default=1200,
                    help="Generic Java/native chain limit")
    ap.add_argument("--entry-java-max-steps", type=int, default=3000,
                    help="Per-entry BFS step budget for generic entry->oneway Java mining")
    ap.add_argument("--query-entry", default=None,
                    help="Optional: query-mode entry (full name or substring)")
    ap.add_argument("--query-sink", default=None,
                    help="Optional: query-mode sink (full ONEWAY name)")
    ap.add_argument("--query-max-depth", type=int, default=16,
                    help="Maximum depth for query mode")
    ap.add_argument("--output",    default="/home/chains_report.json")
    args = ap.parse_args()
    
    # ── Step 1: AIDL ──
    print("[1/6] Parsing AIDL files...")
    aidl_db   = parse_all_aidl(args.aosp_root, args.aidl_dirs)
    oneway_s  = get_oneway_set(aidl_db)
    entry_s   = get_entry_set(aidl_db)
    print(f"      {len(aidl_db)} interfaces  |  "
          f"{len(oneway_s)} ONEWAY  |  {len(entry_s)} entries")

    # ── Step 2: LLM interface prioritization ──
    agent = None
    llm_model = ((args.llm_model or " ").strip() or " ")
    llm_base_url = args.llm_base_url
    llm_key = " "

    if args.llm_provider == "deepseek":
        llm_key = ((args.deepseek_key or " ").strip() or " ")
        if llm_key == " ":
            llm_key = ((DEEPSEEK_API_KEY_LOCAL or " ").strip() or " ")
        if llm_key == " ":
            llm_key = ((os.environ.get("DEEPSEEK_API_KEY", " ")).strip() or " ")
        if llm_key == " ":
            llm_key = ((args.llm_key or " ").strip() or " ")
        if not llm_base_url:
            llm_base_url = "https://api.deepseek.com"
    else:
        llm_key = ((args.llm_key or os.environ.get("OPENAI_API_KEY", " ")).strip() or " ")

    if HAS_LLM and llm_key.strip() and llm_model.strip():
        agent = LLMAgent(llm_key, llm_model, llm_base_url)

    if agent:
        print("[2/6] LLM: Prioritizing interfaces...")
        top_ifaces = agent.prioritize_interfaces(aidl_db)
        top_names  = {t['interface'] for t in top_ifaces}
        if top_names:
            entry_s = {e for e in entry_s if e.split('.')[0] in top_names}
            print(f"      Focused on {len(top_names)} interfaces → "
                  f"{len(entry_s)} entry points")
    else:
        print(f"[2/6] Skipped (no LLM key for provider={args.llm_provider})")
        top_ifaces = []

    # ── Step 3: Java CG + Taint ──
    print("[3/6] Building Java call graph...")
    java_cg, java_meta = build_java_callgraph_with_meta(
        args.aosp_root,
        args.java_dirs,
        max_files=args.max_java_files,
    )
    print(f"      {len(java_cg)} Java methods indexed")
    print("      Running Java taint analysis (source→sink)...")
    java_taint = run_java_taint_analysis(java_cg, java_meta, max_depth=10, max_chains=max(120, args.max_chains))
    js = java_taint["summary"]
    print(
        "      Java taint chains: "
        f"{js['taint_chains']} | "
        f"oneway-like: {js['oneway_like_chains']}"
    )
    print("      Mining generic Java oneway chains...")
    generic_java = mine_generic_java_oneway_chains(
        java_cg,
        oneway_s,
        max_upstream_depth=6,
        max_chains=max(200, args.max_generic_chains),
    )
    gjs = generic_java["summary"]
    print(
        "      Generic java: "
        f"nodes={gjs['java_nodes']} | "
        f"sinks={gjs['oneway_sinks']} | "
        f"chains={gjs['generic_java_chains']} | "
        f"processed_sinks={gjs.get('generic_java_processed_sinks', 0)}"
    )
    print("      Mining generic entry->oneway java chains...")
    generic_entry_java = mine_generic_entry_to_oneway_java_chains(
        java_cg,
        entry_s,
        oneway_s,
        max_depth=14,
        max_steps_per_entry=args.entry_java_max_steps,
        max_chains=max(300, args.max_generic_chains),
    )
    gej = generic_entry_java["summary"]
    print(
        "      Entry->oneway java: "
        f"entries={gej['entry_methods']} | "
        f"entries_with_chains={gej['entries_with_chains']} | "
        f"chains={gej['entry_to_oneway_chains']}"
    )

    # ── Step 4: JNI Bridge ──
    print("[4/6] Detecting JNI bridges...")
    jni_bridge = build_jni_bridge(
        args.aosp_root,
        jni_dirs=args.native_dirs,
        java_dirs=args.java_dirs,
        max_java_files=args.max_java_files,
    )
    confirmed  = sum(1 for v in jni_bridge.values() if v['source_file'])
    print(f"      {len(jni_bridge)} native methods  |  "
          f"{confirmed} with confirmed C source")

    # ── Step 5: Native CG + ONEWAY sites ──
    print("[5/6] Building native call graph...")
    native_cg, oneway_sites = build_native_callgraph_and_find_oneway(
        args.aosp_root, oneway_s, args.native_dirs
    )
    print(f"      {len(native_cg)} native functions  |  "
          f"{len(oneway_sites)} direct ONEWAY sites")

    print("      Mining generic native oneway chains...")
    generic_native = mine_generic_native_oneway_chains(
        native_cg,
        oneway_sites,
        max_upstream_depth=3,
        max_chains=max(120, args.max_generic_chains),
    )
    gns = generic_native["summary"]
    print(
        "      Generic native: "
        f"callers={gns['oneway_callers']} | "
        f"sinks={gns['unique_sinks']} | "
        f"chains={gns['generic_native_chains']}"
    )

    if agent and oneway_sites:
        print("      LLM: Filtering native ONEWAY sites...")
        top_native = agent.filter_native_functions(oneway_sites, native_cg)
        top_n_funcs = {n['native_function'] for n in top_native}
        oneway_sites = {k: v for k, v in oneway_sites.items()
                        if k in top_n_funcs}
        print(f"      Kept {len(oneway_sites)} high-priority native sites")
    else:
        top_native = []

    # ── Step 6: Chain synthesis ──
    print("[6/6] Finding chains (BFS)...")
    raw_chains = find_chains(
        java_cg, entry_s, oneway_s,
        jni_bridge, native_cg, oneway_sites,
        max_chains=args.max_chains
    )
    print(f"      {len(raw_chains)} candidate chains found")

    # LLM chain feasibility evaluation
    results = []
    if agent:
        print("      LLM: Evaluating feasibility...")
        for chain in raw_chains:
            ev = agent.evaluate_chain(chain)
            results.append({"chain": chain, "evaluation": ev})
        # Keep only feasible chains
        results = [r for r in results if r['evaluation'].get('feasible')]
        print(f"      {len(results)} feasible chains after LLM filter")
    else:
        results = [{"chain": c, "evaluation": None} for c in raw_chains]

    # Inject generic native mining results into main chains
    injected_native = []
    for chain in generic_native.get("chains", []):
        injected_native.append({
            "chain": chain,
            "evaluation": {
                "source": "generic_native",
                "confidence": "MEDIUM",
            }
        })

    if injected_native:
        # Deduplicate by full chain string
        seen = {" -> ".join(r.get("chain", [])) for r in results}
        for item in injected_native:
            key = " -> ".join(item.get("chain", []))
            if key not in seen:
                results.append(item)
                seen.add(key)

    # Inject generic Java oneway chains
    injected_java = []
    for chain in generic_java.get("chains", []):
        injected_java.append({
            "chain": chain,
            "evaluation": {
                "source": "generic_java",
                "confidence": "MEDIUM",
            }
        })
    if injected_java:
        seen = {" -> ".join(r.get("chain", [])) for r in results}
        for item in injected_java:
            key = " -> ".join(item.get("chain", []))
            if key not in seen:
                results.append(item)
                seen.add(key)

    # Optional: inject generic query-mode entry->sink chains
    query_result = None
    if args.query_entry and args.query_sink:
        print("      Query mode: searching entry -> sink chains...")
        query_result = query_entry_to_sink_chains(
            java_cg,
            entry_s,
            oneway_s,
            query_entry=args.query_entry,
            query_sink=args.query_sink,
            max_depth=args.query_max_depth,
            max_results=30,
        )
        print(
            "      Query result: "
            f"entries={query_result['summary']['matched_entries']} | "
            f"chains={query_result['summary']['chains']}"
        )
        seen = {" -> ".join(r.get("chain", [])) for r in results}
        for chain in query_result.get("chains", []):
            key = " -> ".join(chain)
            if key in seen:
                continue
            results.append({
                "chain": chain,
                "evaluation": {
                    "source": "query_entry_sink",
                    "confidence": "HIGH",
                }
            })
            seen.add(key)

    # Inject generic entry(non-ONEWAY) -> oneway Java chains
    injected_entry_java = []
    for chain in generic_entry_java.get("chains", []):
        injected_entry_java.append({
            "chain": chain,
            "evaluation": {
                "source": "generic_entry_oneway_java",
                "confidence": "MEDIUM",
            }
        })
    if injected_entry_java:
        seen = {" -> ".join(r.get("chain", [])) for r in results}
        for item in injected_entry_java:
            key = " -> ".join(item.get("chain", []))
            if key not in seen:
                results.append(item)
                seen.add(key)

    # Sort by confidence
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, None: 3}
    results.sort(key=lambda x:
        order.get((x['evaluation'] or {}).get('confidence'), 3))

    # Output
    print("\n" + "="*60)
    print("TOP CHAINS")
    print("="*60)
    for r in results[:10]:
        print_chain(r['chain'], r['evaluation'])

    report = {
        "summary": {
            "aidl_interfaces":    len(aidl_db),
            "oneway_methods":     len(oneway_s),
            "entries_analyzed":   len(entry_s),
            "raw_chains":         len(raw_chains),
            "feasible_chains":    len(results),
            "generic_java_injected": len(injected_java),
            "generic_entry_java_injected": len(injected_entry_java),
            "generic_native_injected": len(injected_native),
        },
        "java_taint":          java_taint,
        "generic_java":        generic_java,
        "generic_entry_java":  generic_entry_java,
        "generic_native":      generic_native,
        "query_chains":        query_result,
        "priority_interfaces": top_ifaces,
        "priority_native":     top_native,
        "chains":              results,
    }
    with open(args.output, 'w') as f:
        json.dump(report, f, indent=2)
    print(f"Report saved → {args.output}")


if __name__ == "__main__":
    main()
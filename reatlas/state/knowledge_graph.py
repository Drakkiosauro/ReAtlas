"""Per-case knowledge graph `<case_dir>/graph.json` (Block 13, D1).

Fed incrementally and idempotently by every saved Evidence (EvidenceStore listener) plus a sync of findings,
annotations and child cases. Every edge carries the `evidence_id`s that support it.

Node types: artifact, function, string, import, ioc, section, finding, annotation, child_case, library.
Edge types: calls, references_string, imports, contains, derived_from, annotated_as, supports_finding.
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections import deque
from pathlib import Path
from typing import Any

from reatlas.core.schemas import Evidence, utc_now
from reatlas.state.case_store import CaseStore, atomic_write_json

NODE_TYPES = ("artifact", "function", "string", "import", "ioc", "section", "finding", "annotation", "child_case", "library")
EDGE_TYPES = ("calls", "references_string", "imports", "contains", "derived_from", "annotated_as", "supports_finding")


def _imp_id(name: str) -> str:
    n = str(name or "").strip()
    if "!" in n:
        lib, api = n.split("!", 1)
    else:
        lib, api = "", n
    lib = lib.lower().replace(".dll", "")
    for pre in ("sym.imp.", "imp."):
        if api.startswith(pre):
            api = api[len(pre):]
    if "." in api and not lib:
        lib, api = api.rsplit(".", 1)[0].lower().replace(".dll", "").replace("_dll", ""), api.rsplit(".", 1)[1]
    return f"import:{lib}!{api}" if lib else f"import:{api}"


def _str_id(text: str) -> str:
    return "string:" + hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:12]


class KnowledgeGraph:
    def __init__(self, case_store: CaseStore) -> None:
        self.case_store = case_store
        self._lock = threading.RLock()

    def file_path(self, case_id: str) -> Path:
        return self.case_store.case_dir(case_id) / "graph.json"

    def load(self, case_id: str) -> dict[str, Any]:
        p = self.file_path(case_id)
        if p.is_file():
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
                d.setdefault("nodes", {})
                d.setdefault("edges", {})
                d.setdefault("ingested", [])
                return d
            except Exception:
                pass
        return {"schema_version": "1.0", "nodes": {}, "edges": {}, "ingested": []}

    def _save(self, case_id: str, g: dict[str, Any]) -> None:
        g["updated_at"] = utc_now().isoformat()
        g["ingested"] = g.get("ingested", [])[-5000:]
        atomic_write_json(self.file_path(case_id), g)

    # ------------------------------------------------------------------ primitives
    @staticmethod
    def _node(g: dict[str, Any], nid: str, ntype: str, label: str, **props: Any) -> str:
        n = g["nodes"].get(nid)
        if n is None:
            g["nodes"][nid] = {"type": ntype, "label": str(label)[:200], **{k: v for k, v in props.items() if v is not None}}
        else:
            for k, v in props.items():
                if v is not None and k not in n:
                    n[k] = v
            if label and (n.get("label", "").startswith(("fcn.", "0x", "sub_")) and not str(label).startswith(("fcn.", "0x"))):
                n["label"] = str(label)[:200]
        return nid

    @staticmethod
    def _edge(g: dict[str, Any], src: str, dst: str, etype: str, evidence_id: str | None) -> None:
        key = f"{src}|{etype}|{dst}"
        e = g["edges"].get(key)
        if e is None:
            g["edges"][key] = {"src": src, "dst": dst, "type": etype, "evidence_ids": [evidence_id] if evidence_id else []}
        elif evidence_id and evidence_id not in e["evidence_ids"]:
            e["evidence_ids"].append(evidence_id)
            e["evidence_ids"] = e["evidence_ids"][-20:]

    # ------------------------------------------------------------------ ingestion
    def ingest_evidence(self, ev: Evidence) -> int:
        """Idempotently add nodes/edges implied by `ev`; returns number of new edges."""
        with self._lock:
            g = self.load(ev.case_id)
            if ev.evidence_id in g["ingested"]:
                return 0
            before = len(g["edges"])
            art = self._node(g, "artifact", "artifact", ev.target_sha256[:12], sha256=ev.target_sha256)
            tool = ev.provenance.tool_name
            f = ev.facets or {}
            eid = ev.evidence_id
            if tool == "triage_binary":
                for s in (f.get("sections") or [])[:200]:
                    sid = self._node(g, f"section:{s.get('name')}", "section", s.get("name"), entropy=s.get("entropy"),
                                     permissions=s.get("permissions"))
                    self._edge(g, art, sid, "contains", eid)
                for imp in (f.get("imports") or [])[:4000]:
                    iid = self._node(g, _imp_id(f"{imp.get('library')}!{imp.get('function')}"), "import",
                                     f"{imp.get('library')}!{imp.get('function')}")
                    self._edge(g, art, iid, "imports", eid)
            elif tool == "extract_strings_iocs":
                for ioc in (f.get("iocs") or [])[:2000]:
                    nid = self._node(g, f"ioc:{ioc.get('type')}:{str(ioc.get('value'))[:200]}", "ioc", ioc.get("value"),
                                     ioc_type=ioc.get("type"))
                    self._edge(g, art, nid, "contains", eid)
                for s in (f.get("interesting_strings") or [])[:500]:
                    txt = str(s.get("string") or s.get("value") or "")
                    if txt:
                        self._edge(g, art, self._node(g, _str_id(txt), "string", txt), "contains", eid)
            elif tool == "list_code_units":
                for u in (f.get("units") or [])[:20000]:
                    addr = str(u.get("address") or "")
                    if not addr.startswith("0x"):
                        continue
                    fid = self._node(g, f"function:{addr}", "function", u.get("name") or addr,
                                     is_entry=bool(u.get("is_entry")) or None,
                                     signals=list(u.get("suspicious_signals") or []) or None)
                    self._edge(g, art, fid, "contains", eid)
                    for c in (u.get("callees") or [])[:64]:
                        cs = str(c)
                        if "imp." in cs or "!" in cs:
                            self._edge(g, fid, self._node(g, _imp_id(cs), "import", cs), "calls", eid)
                    lib = u.get("library")
                    if isinstance(lib, dict) and lib.get("tag"):
                        lid = self._node(g, f"library:{lib['tag'].split(':', 1)[-1]}", "library", lib["tag"])
                        self._edge(g, fid, lid, "annotated_as", eid)
                for lib in ((f.get("library_recognition") or {}).get("libraries") or []):
                    lid = self._node(g, f"library:{lib.get('id')}", "library", lib.get("name"), version=lib.get("version"))
                    self._edge(g, art, lid, "contains", eid)
            elif tool == "code_workbench":
                act = str((ev.summary or {}).get("action") or "")
                for r in (f.get("results") or [])[:5000]:
                    fn = r.get("function") or {}
                    if act == "xrefs_to" and fn.get("address"):
                        fid = self._node(g, f"function:{fn['address']}", "function", fn.get("name"))
                        kind = r.get("to_kind")
                        if kind == "import":
                            self._edge(g, fid, self._node(g, _imp_id(str(r.get("to_name"))), "import", r.get("to_name")), "calls", eid)
                        elif kind == "string":
                            self._edge(g, fid, self._node(g, _str_id(str(r.get("to_name"))), "string", r.get("to_name")),
                                       "references_string", eid)
                        else:
                            self._edge(g, fid, self._node(g, f"function:{r.get('to')}", "function", r.get("to_name") or r.get("to")), "calls", eid)
                    elif act == "string_refs":
                        sid = self._node(g, _str_id(str(r.get("string"))), "string", r.get("string"), vaddr=r.get("vaddr"))
                        for fnr in r.get("functions") or []:
                            if fnr and fnr.get("address"):
                                self._edge(g, self._node(g, f"function:{fnr['address']}", "function", fnr.get("name")), sid,
                                           "references_string", eid)
                    elif act == "xrefs_from":
                        src = (ev.summary or {}).get("function") or {}
                        if not src.get("address"):
                            continue
                        sfid = self._node(g, f"function:{src['address']}", "function", src.get("name"))
                        if r.get("import"):
                            self._edge(g, sfid, self._node(g, _imp_id(r["import"]), "import", r["import"]), "calls", eid)
                        elif r.get("string"):
                            self._edge(g, sfid, self._node(g, _str_id(r["string"]), "string", r["string"]), "references_string", eid)
                        elif r.get("callee") and r["callee"].get("address"):
                            self._edge(g, sfid, self._node(g, f"function:{r['callee']['address']}", "function", r["callee"].get("name")), "calls", eid)
                for e in (f.get("edges") or [])[:5000]:
                    a = self._node(g, f"function:{e['from']}", "function", e.get("from_name") or e["from"])
                    bname = str(e.get("to_name") or "")
                    b = (self._node(g, _imp_id(bname), "import", bname) if "!" in bname
                         else self._node(g, f"function:{e['to']}", "function", bname or e["to"]))
                    self._edge(g, a, b, "calls", eid)
            g["ingested"].append(eid)
            self._save(ev.case_id, g)
            return len(g["edges"]) - before

    def sync_case(self, case_id: str, *, findings: list[Any], annotations: dict[str, Any], child_cases: list[dict[str, Any]]) -> None:
        """Bring findings, annotations and child cases into the graph (idempotent)."""
        with self._lock:
            g = self.load(case_id)
            art = self._node(g, "artifact", "artifact", case_id)
            for fnd in findings:
                fid = self._node(g, f"finding:{fnd.finding_id}", "finding", fnd.title, epistemic=fnd.epistemic_kind.value)
                for loc in fnd.locations or []:
                    loc_s = str(loc).lower()
                    if loc_s.startswith("0x"):
                        self._edge(g, self._node(g, f"function:{loc_s}", "function", loc_s), fid, "supports_finding",
                                   (fnd.evidence_ids or [None])[0])
                if not fnd.locations:
                    self._edge(g, art, fid, "supports_finding", (fnd.evidence_ids or [None])[0])
            names = annotations.get("names") or {}
            # drop annotation nodes/edges whose annotation was removed, restore engine labels
            for nid in [n for n in g["nodes"] if n.startswith("annotation:") and n.split(":", 1)[1] not in names]:
                g["nodes"].pop(nid, None)
                for k in [k for k, e in g["edges"].items() if e["src"] == nid or e["dst"] == nid]:
                    g["edges"].pop(k, None)
            for nid, n in g["nodes"].items():
                if n["type"] == "function" and n.get("engine_label") and nid.split(":", 1)[1] not in names:
                    n["label"] = n["engine_label"]
            for addr, rec in names.items():
                aid = self._node(g, f"annotation:{addr}", "annotation", rec.get("name"), epistemic=rec.get("epistemic"))
                g["nodes"][aid]["label"] = str(rec.get("name"))[:200]
                fnode = g["nodes"].get(f"function:{addr}")
                if fnode is not None:
                    fnode.setdefault("engine_label", fnode.get("label"))
                    fnode["label"] = rec.get("name")
                self._edge(g, f"function:{addr}" if fnode is not None else art, aid, "annotated_as", rec.get("evidence_id"))
            for addr, tags in (annotations.get("tags") or {}).items():
                for t in tags:
                    if t.startswith("library:") and f"function:{addr}" in g["nodes"]:
                        self._edge(g, f"function:{addr}", self._node(g, f"library:{t.split(':', 1)[1]}", "library", t), "annotated_as", None)
            for ch in child_cases:
                cid = self._node(g, f"child_case:{ch.get('case_id')}", "child_case", ch.get("filename"),
                                 relation=ch.get("relation"), sha256=ch.get("sha256"))
                self._edge(g, cid, art, "derived_from", None)
            self._save(case_id, g)

    # ------------------------------------------------------------------ queries
    def stats(self, case_id: str) -> dict[str, Any]:
        g = self.load(case_id)
        nt: dict[str, int] = {}
        for n in g["nodes"].values():
            nt[n["type"]] = nt.get(n["type"], 0) + 1
        et: dict[str, int] = {}
        for e in g["edges"].values():
            et[e["type"]] = et.get(e["type"], 0) + 1
        return {"nodes": len(g["nodes"]), "edges": len(g["edges"]), "node_types": nt, "edge_types": et,
                "evidence_ingested": len(g["ingested"])}

    def find_node(self, g: dict[str, Any], query: str) -> str | None:
        q = (query or "").strip()
        if q in g["nodes"]:
            return q
        ql = q.lower()
        for prefix in ("function:", "import:", "annotation:"):
            if prefix + ql in g["nodes"]:
                return prefix + ql
        rank = {"function": 0, "import": 1, "string": 2, "ioc": 3}
        exact = [nid for nid, n in g["nodes"].items()
                 if str(n.get("label", "")).lower() == ql or nid.lower().endswith("!" + ql)]
        if exact:
            return sorted(exact, key=lambda x: rank.get(g["nodes"][x]["type"], 9))[0]
        for nid, n in g["nodes"].items():
            if ql in str(n.get("label", "")).lower():
                return nid
        return None

    def neighbors(self, case_id: str, node: str, *, limit: int = 100) -> dict[str, Any]:
        g = self.load(case_id)
        nid = self.find_node(g, node)
        if nid is None:
            raise KeyError(f"Graph node '{node}' not found. Use case_manage(action='graph', graph_action='stats').")
        out, inc = [], []
        for e in g["edges"].values():
            if e["src"] == nid:
                out.append({"type": e["type"], "node": e["dst"], "label": g["nodes"].get(e["dst"], {}).get("label"), "evidence_ids": e["evidence_ids"][:3]})
            elif e["dst"] == nid:
                inc.append({"type": e["type"], "node": e["src"], "label": g["nodes"].get(e["src"], {}).get("label"), "evidence_ids": e["evidence_ids"][:3]})
        return {"node": nid, "node_data": g["nodes"][nid], "outgoing_count": len(out), "incoming_count": len(inc),
                "outgoing": out[:limit], "incoming": inc[:limit]}

    def find_path(self, case_id: str, a: str, b: str, *, max_nodes: int = 50000) -> dict[str, Any]:
        """Shortest undirected path between two nodes (explains how two facts are connected)."""
        g = self.load(case_id)
        na, nb = self.find_node(g, a), self.find_node(g, b)
        if na is None or nb is None:
            raise KeyError(f"Graph node not found: {a if na is None else b}")
        adj: dict[str, list[tuple[str, str, str]]] = {}
        for e in g["edges"].values():
            adj.setdefault(e["src"], []).append((e["dst"], e["type"], "->"))
            adj.setdefault(e["dst"], []).append((e["src"], e["type"], "<-"))
        def _bfs(avoid_hub: bool) -> dict[str, tuple[str, str, str] | None]:
            prev: dict[str, tuple[str, str, str] | None] = {na: None}
            q: deque[str] = deque([na])
            while q and len(prev) < max_nodes:
                cur = q.popleft()
                if cur == nb:
                    break
                if avoid_hub and cur == "artifact" and cur != na:
                    continue
                for nxt, et, d in adj.get(cur, []):
                    if nxt not in prev:
                        prev[nxt] = (cur, et, d)
                        q.append(nxt)
            return prev

        prev = _bfs(True)
        via_hub = False
        if nb not in prev:
            prev = _bfs(False)
            via_hub = True
        if nb not in prev:
            return {"from": na, "to": nb, "found": False, "steps": []}
        steps = []
        cur = nb
        while prev[cur] is not None:
            p, et, d = prev[cur]  # type: ignore[misc]
            steps.append({"from": p, "edge": f"{d}{et}", "to": cur, "to_label": g["nodes"].get(cur, {}).get("label")})
            cur = p
        steps.reverse()
        return {"from": na, "to": nb, "found": True, "length": len(steps), "via_artifact_hub": via_hub, "steps": steps}

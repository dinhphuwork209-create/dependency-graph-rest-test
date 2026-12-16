"""Read-only OpenAPI/HAR inventory for a configured API."""
from __future__ import annotations
import argparse, csv, json, re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

METHODS={"get","post","put","patch","delete","options","head"}
STATIC_SUFFIXES={".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot"}
STATIC_PREFIXES=("/static/", "/images/", "/assets/")
STATIC_PATHS={"/manifest.json", "/favicon.ico"}

def header_value(headers, name):
    return next((str(h.get("value", "")) for h in headers or [] if h.get("name", "").lower()==name.lower()), "")

def non_api_har_reason(method, path, request, response):
    lower=path.lower()
    suffix=Path(lower).suffix
    if lower in STATIC_PATHS or lower.startswith(STATIC_PREFIXES) or suffix in STATIC_SUFFIXES:
        return "static_asset_path"
    accept=header_value(request.get("headers"), "accept").lower()
    mime=str(response.get("content",{}).get("mimeType", "")).split(";",1)[0].lower()
    if method=="GET" and mime=="text/html" and "text/html" in accept:
        return "html_document_navigation"
    if method=="GET" and mime=="text/html" and "image/" in accept:
        return "image_asset_fallback"
    return ""
def resolve_ref(value, doc):
    seen=set()
    while isinstance(value,dict) and "$ref" in value:
        ref=value["$ref"]
        if not isinstance(ref,str) or not ref.startswith("#/") or ref in seen: return {}
        seen.add(ref); target=doc
        for part in ref[2:].split("/"):
            part=part.replace("~1","/").replace("~0","~")
            target=target.get(part,{}) if isinstance(target,dict) else {}
        value=target
    return value
def fields(schema,doc):
    schema=resolve_ref(schema,doc)
    if not isinstance(schema,dict): return []
    out=list(schema.get("properties",{}).keys())
    for branch in schema.get("allOf",[])+schema.get("oneOf",[])+schema.get("anyOf",[]): out+=fields(branch,doc)
    return list(dict.fromkeys(out))
def matcher(path):
    parts=re.split(r"(\{[^/{}]+\})",path)
    return re.compile("^"+"".join("[^/]+" if p.startswith("{") and p.endswith("}") else re.escape(p) for p in parts)+"$")
def json_keys(text):
    if not isinstance(text,str) or not text: return []
    try: value=json.loads(text)
    except (json.JSONDecodeError,TypeError): return []
    return list(value.keys()) if isinstance(value,dict) else []
def main():
    ap=argparse.ArgumentParser(description="Read OpenAPI/HAR and make redacted endpoint tables; no HTTP calls.")
    ap.add_argument("--openapi",required=True,type=Path)
    ap.add_argument("--har",type=Path,action="append",default=[],help="HAR file; repeat for multiple captures")
    ap.add_argument("--base-url",help="API server URL used to select HAR traffic; defaults to the first OpenAPI server")
    ap.add_argument("--out",required=True,type=Path)
    a=ap.parse_args(); doc=json.loads(a.openapi.read_text(encoding="utf-8-sig"))
    har_entries=[]
    for har_path in a.har:
        har=json.loads(har_path.read_text(encoding="utf-8-sig"))
        har_entries.extend(har.get("log",{}).get("entries",[]))
    base_url=a.base_url or next((s.get("url") for s in doc.get("servers",[]) if s.get("url")),"http://localhost")
    base=urlsplit(base_url); base_path=base.path.rstrip("/")
    local_hosts={"localhost","127.0.0.1","::1"}
    def same_origin(url):
        if url.hostname in local_hosts and base.hostname in local_hosts:
            host_matches=True
        else:
            host_matches=url.hostname==base.hostname
        port_matches=(base.port is None or url.port==base.port)
        return host_matches and port_matches
    ops=[]
    for path,item in doc.get("paths",{}).items():
        for method,op in item.items():
            if method.lower() not in METHODS or not isinstance(op,dict): continue
            params=item.get("parameters",[])+op.get("parameters",[])
            inp=[f"{p.get('name','?')}:{p.get('in','?')}" for p in params]
            rb=resolve_ref(op.get("requestBody",{}),doc); types=[]
            if isinstance(rb,dict):
                for mt,media in rb.get("content",{}).items():
                    types.append(mt); inp += [f"{x}:body" for x in fields(media.get("schema",{}),doc)]
            ops.append({"method":method.upper(),"path":path,"operation_id":op.get("operationId",""),"inputs":", ".join(dict.fromkeys(inp)),"content_types":", ".join(types),"matcher":matcher(path),"literal":sum(not x.startswith("{") for x in path.strip("/").split("/"))})
    obs=defaultdict(lambda:{"count":0,"statuses":Counter(),"request_fields":set(),"response_keys":set()}); extra=Counter(); extra_obs=defaultdict(lambda:{"count":0,"statuses":Counter(),"request_fields":set(),"response_keys":set()}); filtered=Counter(); api_count=0
    for e in har_entries:
        req=e.get("request",{}); resp=e.get("response",{}); u=urlsplit(req.get("url",""))
        if not same_origin(u): continue
        api_path=u.path
        if base_path:
            if api_path==base_path: api_path="/"
            elif api_path.startswith(base_path+"/"): api_path=api_path[len(base_path):]
            else: continue
        method=req.get("method","").upper(); candidates=[o for o in ops if o["method"]==method and o["matcher"].fullmatch(api_path)]
        candidates.sort(key=lambda o:(o["path"]==api_path,o["literal"]),reverse=True)
        if not candidates:
            reason=non_api_har_reason(method,api_path,req,resp)
            if reason:
                filtered[(method,api_path,reason)]+=1
                continue
        api_count+=1
        if not candidates:
            extra[(method,api_path)]+=1; row=extra_obs[(method,api_path)]; row["count"]+=1; row["statuses"][str(resp.get("status","?"))]+=1
        else:
            row=obs[(method,candidates[0]["path"])]; row["count"]+=1; row["statuses"][str(resp.get("status","?"))]+=1
        post=req.get("postData",{}); names=json_keys(post.get("text"))
        if not names: names=[p.get("name","") for p in post.get("params",[]) if p.get("name")]
        row["request_fields"].update(names); row["request_fields"].update(q.get("name","") for q in req.get("queryString",[]) if q.get("name")); row["response_keys"].update(json_keys(resp.get("content",{}).get("text")))
    a.out.mkdir(parents=True,exist_ok=True)
    columns=["source","method","path","operation_id","openapi_inputs","body_content_types","har_requests","har_statuses","har_input_field_names","response_json_keys"]
    with (a.out/"endpoint-inventory.csv").open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.DictWriter(f,fieldnames=columns); w.writeheader()
        for op in sorted(ops,key=lambda x:(x["path"],x["method"])):
            r=obs[(op["method"],op["path"])]; codes=", ".join(f"{c}x{r['statuses'][c]}" for c in sorted(r["statuses"],key=lambda x:int(x) if x.isdigit() else 999))
            w.writerow({"source":"OpenAPI","method":op["method"],"path":op["path"],"operation_id":op["operation_id"],"openapi_inputs":op["inputs"],"body_content_types":op["content_types"],"har_requests":r["count"],"har_statuses":codes,"har_input_field_names":", ".join(sorted(r["request_fields"])),"response_json_keys":", ".join(sorted(r["response_keys"]))})
        for (method,path),_ in sorted(extra.items()):
            r=extra_obs[(method,path)]; codes=", ".join(f"{c}x{r['statuses'][c]}" for c in sorted(r["statuses"],key=lambda x:int(x) if x.isdigit() else 999))
            w.writerow({"source":"HAR-only (not in OpenAPI)","method":method,"path":path,"operation_id":"","openapi_inputs":"","body_content_types":"","har_requests":r["count"],"har_statuses":codes,"har_input_field_names":", ".join(sorted(r["request_fields"])),"response_json_keys":", ".join(sorted(r["response_keys"]))})
    with (a.out/"unmapped-har-routes.csv").open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.writer(f); w.writerow(["method","path","har_requests","har_statuses"])
        for (m,p),n in sorted(extra.items()):
            r=extra_obs[(m,p)]; codes=", ".join(f"{c}x{r['statuses'][c]}" for c in sorted(r["statuses"],key=lambda x:int(x) if x.isdigit() else 999)); w.writerow([m,p,n,codes])
    with (a.out/"filtered-har-routes.csv").open("w",newline="",encoding="utf-8-sig") as f:
        w=csv.writer(f); w.writerow(["method","path","requests","filter_reason"])
        for (m,p,reason),count in sorted(filtered.items()): w.writerow([m,p,count,reason])
    mapped=sum(r["count"] for r in obs.values()); matched_ops=sum(1 for op in ops if obs[(op["method"],op["path"])]["count"])
    servers=", ".join(x.get("url","") for x in doc.get("servers",[])) or "not declared"
    research_routes=len(ops)+len(extra)
    lines=["# OpenAPI/HAR preparation","",f"- OpenAPI {doc.get('openapi','unknown')}: {len(doc.get('paths',{}))} paths, {len(ops)} operations.",f"- Inventory: {research_routes} routes/operations, including {len(extra)} HAR-only routes absent from OpenAPI.",f"- Selected API server: `{base_url}`.",f"- HAR API entries: {api_count}; matched to {matched_ops} OpenAPI operations ({mapped} requests); HAR-only: {sum(extra.values())} requests on {len(extra)} routes.",f"- Filtered likely frontend/static traffic: {sum(filtered.values())} requests across {len(filtered)} routes; see `filtered-har-routes.csv`.","- Only names, counts, and status codes are exported; request values, cookies, credentials, and tokens are omitted.","- Read-only preparation: no HTTP calls, replay, or fuzzing.","","## HAR routes absent from OpenAPI","\n"]
    lines += [f"- `{m} {p}` — {n} request(s)" for (m,p),n in sorted(extra.items())] if extra else ["- None."]
    lines += ["","Files: `endpoint-inventory.csv` (all OpenAPI operations plus likely API HAR-only routes), `unmapped-har-routes.csv` (unmapped API routes), `filtered-har-routes.csv` (excluded likely frontend/static routes).",""]
    (a.out/"README.md").write_text("\n".join(lines),encoding="utf-8")
    print(f"Inventory: {len(ops)+len(extra)} rows ({len(ops)} OpenAPI + {len(extra)} HAR-only); HAR requests: {api_count} total, {mapped} matched, {sum(extra.values())} HAR-only.")
    print(f"Reports written to: {a.out}")
if __name__=="__main__": main()

"""AgentTrace Feature Extraction Audit. Run from project root: python audit_feature_extraction.py"""
import importlib.util, math, sys
from pathlib import Path

ROOT = Path.cwd()
SRC = ROOT / "src"
EXPECTED = {"total_events","instruction_count","action_count","mean_action_interval","action_interval_std","action_regularity","mean_instruction_delay","action_rate","tool_use_count","unique_tools","repeated_action_ratio"}
results = []

def check(label, ok, note=""):
    results.append(bool(ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {label}" + (f" — {note}" if note else ""))

def ev(ts, typ, action=None, tool=None):
    x={"timestamp":ts,"event_type":typ}
    if action is not None: x["action"]=action
    if tool is not None: x["tool"]=tool
    return x

def near(a,b):
    try: return math.isclose(float(a),float(b),rel_tol=1e-6,abs_tol=1e-6)
    except (TypeError,ValueError): return False

def load():
    matches=[]
    for p in SRC.rglob("*.py"):
        try: s=p.read_text(encoding="utf-8")
        except Exception: continue
        if "def extract_features(" in s: matches.append(p)
    if not matches: raise FileNotFoundError("No extract_features() found under src/")
    if len(matches)>1:
        print("Multiple extract_features modules found; using:", matches[0].relative_to(ROOT))
    p=matches[0]
    spec=importlib.util.spec_from_file_location("agenttrace_extractor_audit",p)
    mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    print("Extractor:",p.relative_to(ROOT))
    return mod.extract_features

def main():
    if not SRC.exists():
        print("Run from AgentTrace project root (src/ not found)."); return 2
    extract=load()
    print("="*65+"\\nAGENTTRACE FEATURE EXTRACTION AUDIT\\n"+"="*65)
    sample=[ev("2026-01-01T00:00:00Z","human_instruction"),ev("2026-01-01T00:00:02Z","tool_call","search","browser"),ev("2026-01-01T00:00:05Z","action","summarize")]
    r=extract(sample)
    check("Returns all 11 expected feature keys",set(r)==EXPECTED)
    check("All returned values are finite numbers",all(isinstance(v,(int,float)) and math.isfinite(v) for v in r.values()))
    check("Total event count",r["total_events"]==3)
    check("Instruction count",r["instruction_count"]==1)
    check("Action count",r["action_count"]==2)
    check("Mean action interval is 3 seconds",near(r["mean_action_interval"],3))
    check("Single interval std is zero",near(r["action_interval_std"],0))
    check("Action rate is actions per second",near(r["action_rate"],2/5))
    timed=[ev("2026-01-01T00:00:00Z","instruction"),ev("2026-01-01T00:00:03Z","action","A"),ev("2026-01-01T00:00:08Z","action","B"),ev("2026-01-01T00:00:10Z","instruction"),ev("2026-01-01T00:00:12Z","action","C")]
    t=extract(timed)
    check("Adjacent-action mean interval is 4.5 sec",near(t["mean_action_interval"],4.5))
    check("Sample interval std is sqrt(0.5)",near(t["action_interval_std"],math.sqrt(.5)))
    check("Regularity equals std divided by mean",near(t["action_regularity"],math.sqrt(.5)/4.5))
    check("Mean next-action instruction delay is 2.5 sec",near(t["mean_instruction_delay"],2.5))
    tools=[ev("2026-01-01T00:00:00Z","tool_call","lookup","browser"),ev("2026-01-01T00:00:01Z","tool_use","lookup","browser"),ev("2026-01-01T00:00:02Z","tool_call","write","filesystem")]
    u=extract(tools)
    check("Tool invocation count is 3",u["tool_use_count"]==3)
    check("Unique tool count is 2",u["unique_tools"]==2)
    check("Repeated action ratio is 1/3",near(u["repeated_action_ratio"],1/3))
    norm=extract([ev("2026-01-01T00:00:00Z"," HUMAN_INSTRUCTION "),ev("2026-01-01T00:00:01Z"," TOOL_CALL ","x","browser")])
    check("Event type case and whitespace normalized",norm["instruction_count"]==1 and norm["action_count"]==1)
    one=extract([ev("2026-01-01T00:00:00Z","action","solo")])
    check("Single-event features remain finite",all(math.isfinite(float(v)) for v in one.values()))
    check("Single event has zero interval and rate",near(one["mean_action_interval"],0) and near(one["action_rate"],0))
    noact=extract([ev("2026-01-01T00:00:00Z","instruction"),ev("2026-01-01T00:00:03Z","human_instruction")])
    check("Instruction-only session has zero action metrics",noact["action_count"]==0 and near(noact["action_rate"],0))
    badts=extract([ev("bad timestamp","action","bad"),ev("2026-01-01T00:00:00Z","action","good")])
    check("Invalid timestamp row excluded",badts["total_events"]==1 and badts["action_count"]==1)
    missing=extract([ev("2026-01-01T00:00:00Z","action"),ev("2026-01-01T00:00:01Z","action")])
    check("Missing action labels are not counted as repeated",near(missing["repeated_action_ratio"],0),"Missing data is not evidence of repetition.")
    unlabelled=extract([ev("2026-01-01T00:00:00Z","tool_call","call"),ev("2026-01-01T00:00:01Z","tool_use","call")])
    check("Tool invocation events count without tool names",unlabelled["tool_use_count"]==2,"Count invocation event types, not only non-null tool labels.")
    try: extract([]); raises=False
    except ValueError: raises=True
    check("Empty event list raises ValueError",raises)
    passed=sum(results); failed=len(results)-passed
    print("="*65+f"\\nAUDIT RESULT: {passed}/{len(results)} passed; {failed} failed.\\n"+"="*65)
    return 1 if failed else 0

if __name__=="__main__": raise SystemExit(main())

#!/bin/sh
# NextTrace-txdev: TCP + ICMP return-path diagnostics. No service or firewall changes.
set -eu
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"
if [ "${1:-}" != "--self-test" ]; then
    [ "$(id -u)" -eq 0 ] || { echo "请使用 root 执行（sudo -i）"; exit 1; }
    [ "$(uname -s)" = Linux ] || { echo "请在 Linux VPS 上运行"; exit 1; }
    deps=
    command -v python3 >/dev/null 2>&1 || deps="python3"
    if ! command -v nexttrace >/dev/null 2>&1; then
        command -v curl >/dev/null 2>&1 || deps="$deps curl ca-certificates"
        command -v bash >/dev/null 2>&1 || deps="$deps bash"
    fi
    if [ -n "$deps" ]; then
        if command -v apk >/dev/null 2>&1; then apk add --no-cache $deps
        elif command -v apt-get >/dev/null 2>&1; then apt-get update && apt-get install -y $deps
        elif command -v dnf >/dev/null 2>&1; then dnf install -y $deps
        elif command -v yum >/dev/null 2>&1; then yum install -y $deps
        elif command -v pacman >/dev/null 2>&1; then pacman -Sy --needed --noconfirm $deps
        else echo "请先安装：$deps"; exit 1
        fi
    fi
    if ! command -v nexttrace >/dev/null 2>&1; then
        echo "正在安装官方 NextTrace ..."
        tmp=$(mktemp)
        trap 'rm -f "$tmp"' EXIT
        trap 'exit 1' HUP INT TERM
        curl -fsSL --connect-timeout 10 --max-time 60 https://nxtrace.org/nt -o "$tmp"
        bash "$tmp"
        rm -f "$tmp"
        trap - EXIT HUP INT TERM
        command -v nexttrace >/dev/null 2>&1 || { echo "NextTrace 安装失败"; exit 1; }
    fi
fi
python3 - "$@" <<'PY'
import argparse
import errno
import ipaddress
import json
import re
import socket
import shutil
import unicodedata
import statistics
import subprocess
import time

TARGETS = [
    ("宁波移动", 4, "111.1.166.71", 443),
    ("宁波电信", 4, "115.231.176.109", 443),
    ("宁波联通", 4, "221.12.61.51", 80),
    ("宁波移动", 6, "2409:8c28:2808:48:40::13", 443),
    ("杭州电信", 6, "240e:f7:a062:3:8000:0:b00:6", 443),
    ("宁波联通", 6, "2408:8740:d4fc:338::1b", 443),
]
ASN_NAMES = {
    "58807":"CMIN2", "58453":"CMI", "9808":"CMNET", "56041":"浙江移动",
    "4809":"CN2", "4134":"163", "23764":"CTGNet", "136188":"浙江电信",
    "9929":"9929/CUII", "4837":"169", "10099":"CUG", "17621":"上海联通",
    "3491":"PCCW", "2497":"IIJ", "2914":"NTT", "3356":"Lumen",
    "1299":"Arelion", "174":"Cogent", "6939":"HE", "6453":"Tata",
    "3257":"GTT", "6762":"Sparkle", "4637":"Telstra", "9304":"HGC",
    "4760":"HKT", "10026":"PCCW", "7473":"Singtel", "15169":"Google",
}
BACKBONES = {"58807","58453","9808","4809","4134","23764","9929","4837","10099"}

def valid_ip(value):
    try: return ipaddress.ip_address(str(value).strip("[]").split("%")[0])
    except ValueError: return None

def unique(seq):
    return list(dict.fromkeys(x for x in seq if x))

def append(path, s):
    if s and (not path or path[-1] != s): path.append(s)

def hop_data(h):
    geo=h.get("Geo") or h.get("geo") or {}
    if not isinstance(geo,dict): geo={}
    address=h.get("Address") or h.get("address") or h.get("ip")
    if isinstance(address,dict): address=address.get("IP") or address.get("ip")
    ip=valid_ip(address or geo.get("ip"))
    a=str(geo.get("asnumber") or geo.get("asn") or h.get("asn") or "").upper().strip()
    a=re.sub(r"^AS\s*", "", a)
    if not a.isdigit() or int(a)==0: a=""
    place=" ".join(unique(str(geo.get(k) or geo.get(k+"_en") or "").strip() for k in ("country","prov","city") if str(geo.get(k) or geo.get(k+"_en") or "").strip() not in ("","*","-")))
    # CN2 59.43 is stronger evidence than a missing or misleading ASN label.
    if ip and ip.version==4 and str(ip).startswith("59.43."):
        label="CN2(59.43)"
        backbone="CN2"
    elif a:
        label=ASN_NAMES.get(a,"AS"+a)
        if a in ASN_NAMES: label+=f"(AS{a})"
        backbone=ASN_NAMES.get(a,"AS"+a) if a in BACKBONES else ""
    else:
        label="私网" if ip and not ip.is_global else "ASN未知"
        backbone=""
    return ip,label,place,backbone

def summarize(data,target):
    target=valid_ip(target)
    rows=data.get("Hops",data.get("hops"))
    if not isinstance(rows,list): raise ValueError("NextTrace JSON 缺少 Hops")
    stop=data.get("StopReason") or data.get("stop_reason") or {}
    if not isinstance(stop,dict): stop={}
    end=stop.get("hop")
    if isinstance(end,int) and end>0: rows=rows[:end]
    lines,places,backbone,details=[],[],[],[]
    replied=0; target_seen=False; intermediate_known=False
    for ttl,row in enumerate(rows,1):
        if isinstance(row,dict): row=[row]
        successes=[]
        for h in row or []:
            if isinstance(h,dict) and (h.get("Success") or h.get("success")):
                successes.append(hop_data(h))
        if not successes:
            append(lines,"*"); append(places,"*"); details.append(f"{ttl:2} *")
            continue
        replied+=1
        a,b=[],[]
        for ip,label,place,bk in successes:
            if ip==target: target_seen=True
            else:
                # Never infer a route class from the destination's ASN alone.
                if ip and ip.is_global and label not in ("ASN未知","私网"):
                    intermediate_known=True
                if bk: append(backbone,bk)
            a.append(label)
            if place: b.append(place)
            details.append(f"{ttl:2} {ip or '?'}  {label}  {place or '位置未知'}")
        append(lines," / ".join(unique(a)))
        append(places," / ".join(unique(b)) or "位置未知")
    reason=stop.get("reason",stop.get("Reason",""))
    if reason=="destination_reached": status="到达目标"
    elif reason=="unreachable": status="收到不可达响应"
    elif reason=="max_hops": status="达到跳数上限"
    elif target_seen: status="目标IP有回应（旧版语义）"
    else: status="未确认到达"
    if not intermediate_known:
        verdict="中间骨干证据不足"
    elif backbone:
        verdict=" → ".join(backbone)
    else:
        verdict="未识别到已知国内骨干"
    return status,verdict,lines,places,replied,len(rows),details

def parse_json(raw):
    try: return json.loads(raw)
    except ValueError:
        for line in re.finditer(r"(?m)^\s*\{",raw):
            try:
                obj,_=json.JSONDecoder().raw_decode(raw[line.start():].lstrip())
                if isinstance(obj,dict) and ("Hops" in obj or "hops" in obj): return obj
            except ValueError: pass
        raise ValueError("未收到可解析的 NextTrace JSON")

def route_exists(ip, port):
    af=socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(af,socket.SOCK_DGRAM) as s:
            s.connect((ip,port))
        return True
    except OSError as e:
        return e.errno not in (errno.ENETUNREACH,errno.EHOSTUNREACH,errno.EAFNOSUPPORT,errno.EADDRNOTAVAIL)

def tcp_probe(ip,port):
    good=[]; refused=0; failed=0
    for _ in range(3):
        start=time.monotonic()
        try:
            with socket.create_connection((ip,port),timeout=3):
                good.append((time.monotonic()-start)*1000)
        except ConnectionRefusedError: refused+=1
        except OSError: failed+=1
    if good: msg=f"TCP {len(good)}/3，均值 {statistics.mean(good):.1f}ms"
    else: msg="TCP 0/3"
    if refused: msg+=f"，拒绝{refused}次"
    if failed: msg+=f"，失败{failed}次"
    return msg

def trace_command(ver,ip,port,helptext,protocol):
    cmd=["nexttrace",f"-{ver}"]
    if protocol=="TCP": cmd+=["-T","-p",str(port)]
    cmd+=["-j","-M","-n","-q","3","-m","30"]
    if "--traceroute" in helptext: cmd+=["--traceroute"]
    if "--timeout" in helptext: cmd+=["--timeout","2000"]
    return cmd+[ip]

def run_nexttrace(ver,ip,port,helptext,protocol):
    cmd=trace_command(ver,ip,port,helptext,protocol)
    p=subprocess.run(cmd,capture_output=True,text=True,errors="replace",timeout=105)
    try: return parse_json(p.stdout)
    except ValueError as e:
        lines=(p.stderr.strip() or p.stdout.strip()).splitlines()
        detail=lines[-1][:180] if lines else f"退出码 {p.returncode}"
        raise RuntimeError(str(e)+"："+detail) from None

def combined_verdict(results):
    evidence={k:v[1] for k,v in results.items()
              if v and v[1] not in ("中间骨干证据不足","未识别到已知国内骨干")}
    if len(evidence)==2:
        if evidence["TCP"]==evidence["ICMP"]:
            return "两种协议均观察到 "+evidence["ICMP"]
        return "两种协议观测结果不同，分别以上方为准，不拼接线路"
    if evidence:
        protocol,verdict=next(iter(evidence.items()))
        return f"采用 {protocol} 可见骨干：{verdict}；另一协议缺少骨干证据"
    return "没有充分骨干证据，不能判断实际回程"

def has_evidence(result):
    return bool(result and result[1] not in ("中间骨干证据不足","未识别到已知国内骨干"))

def short_place(value):
    if value in ("*","位置未知"): return "…"
    parts=value.split()
    if not parts: return "…"
    last=re.sub(r"(市|省)$","",parts[-1])
    if len(parts)>1 and parts[0] not in ("中国","China") and last!=parts[0]:
        return parts[0]+"·"+last
    return last

def compact_path(groups,geo=False):
    path=[]
    for group in groups:
        values=[]
        for item in group.split(" / "):
            if geo:
                val=short_place(item)
            elif item in ("*","ASN未知","私网"):
                val="…"
            else:
                val=re.sub(r"\(AS\d+\)$","",item)
            values.append(val)
        append(path," / ".join(unique(values)))
    return path

def display_width(s):
    return sum(2 if unicodedata.east_asian_width(c) in ("W","F") else 1 for c in s)

def print_path(label,groups):
    width=min(100,max(56,shutil.get_terminal_size((88,24)).columns))
    line="  "+label+"："
    indent=" "*display_width(line)
    for i,item in enumerate(groups or ["未知"]):
        piece=(" → " if i else "")+item
        if i and display_width(line+piece)>width:
            print(line)
            line=indent+"→ "+item
        else:
            line+=piece
    print(line,flush=True)

def route_summary(results):
    observed=[(k,r) for k,r in results.items() if has_evidence(r)]
    if not observed:
        print("  回程：证据不足（请用 --detail 查看原始跳数）",flush=True)
        return
    if len(observed)==2:
        a,b=observed[0][1],observed[1][1]
        if (a[1],compact_path(a[2]),compact_path(a[3],True)) == (b[1],compact_path(b[2]),compact_path(b[3],True)):
            observed=[("ICMP/TCP",a)]
        else:
            print("  回程：两种协议观测路径不同",flush=True)
    for protocol,r in observed:
        print("  骨干 ["+protocol+"]："+r[1],flush=True)
        print_path("线路",compact_path(r[2]))
        print_path("位置",compact_path(r[3],True))

def main():
    p=argparse.ArgumentParser(description="NextTrace-txdev 三网双栈 ICMP + TCP 回程测试")
    group=p.add_mutually_exclusive_group()
    group.add_argument("--v4",action="store_true")
    group.add_argument("--v6",action="store_true")
    mode=p.add_mutually_exclusive_group()
    mode.add_argument("--tcp",action="store_true",help="仅 TCP")
    mode.add_argument("--icmp",action="store_true",help="仅 ICMP")
    p.add_argument("--detail",action="store_true",help="展开每跳 IP/ASN/地理位置")
    p.add_argument("--self-test",action="store_true",help=argparse.SUPPRESS)
    args=p.parse_args()
    if args.self_test:
        self_test(); return
    protocols=["TCP"] if args.tcp else ["ICMP"] if args.icmp else ["ICMP","TCP"]
    try:
        h=subprocess.run(["nexttrace","--help"],capture_output=True,text=True,timeout=10)
        helptext=h.stdout+h.stderr
    except Exception: helptext=""
    print("\nNextTrace-txdev  |  "+" + ".join(protocols),flush=True)
    last_ver=None
    for carrier,ver,ip,port in TARGETS:
        if args.v4 and ver!=4 or args.v6 and ver!=6: continue
        if ver!=last_ver:
            print("\n════════════ IPv"+str(ver)+" ════════════",flush=True)
            last_ver=ver
        addr=f"[{ip}]:{port}" if ver==6 else f"{ip}:{port}"
        print(f"\n【{carrier}】 {addr}",flush=True)
        if not route_exists(ip,port):
            print("  跳过：本机无 IPv"+str(ver)+" 路由",flush=True)
            continue
        results={}
        for protocol in protocols:
            prefix="ICMP" if protocol=="ICMP" else tcp_probe(ip,port)
            try:
                d=run_nexttrace(ver,ip,port,helptext,protocol)
                r=summarize(d,ip)
                results[protocol]=r
                status,verdict,lines,places,replied,total,details=r
                if protocol=="TCP" and total==1 and replied==1:
                    print(f"  {prefix} | 单跳回应，不作线路依据",flush=True)
                else:
                    print(f"  {prefix} | {status} | {replied}/{total} 跳",flush=True)
                if args.detail:
                    print("    原始骨干："+verdict)
                    print_path("原始线路",lines)
                    print_path("原始位置",places)
                    print(*details,sep="\n",flush=True)
            except (RuntimeError,ValueError,OSError,subprocess.TimeoutExpired) as e:
                results[protocol]=None
                print(f"  {prefix} | 追踪失败"+(f"：{e}" if args.detail else "（--detail 查看原因）"),flush=True)
        route_summary(results)
    print("\n注：… 表示未识别的跳或位置，并非丢包。线路不证明商业等级。",flush=True)

def self_test():
    def hop(ip,asn,city):
        return {"Success":True,"Address":{"IP":ip},"Geo":{"asnumber":asn,"country":"中国","city":city}}
    x={"Hops":[[hop("59.43.1.1","4134","上海")],[hop("202.97.1.1","4134","杭州")],[hop("115.231.176.109","136188","宁波")]],"StopReason":{"reason":"destination_reached","hop":3}}
    a=summarize(x,"115.231.176.109")
    assert a[0]=="到达目标" and a[1]=="CN2 → 163" and "CN2(59.43)" in a[2]
    assert "中国 上海" in a[3]
    x={"Hops":[[{"Success":False}],[hop("221.12.61.51","4837","宁波")]],"StopReason":{"reason":"destination_reached","hop":2}}
    a=summarize(x,"221.12.61.51")
    assert a[1]=="中间骨干证据不足" and a[2][0]=="*"
    x={"Hops":[[hop("2409:8c28:2808:48:40:0:0:13","56041","宁波")]]}
    assert summarize(x,"2409:8c28:2808:48:40::13")[0].startswith("目标IP有回应")
    x={"Hops":[[hop("240e:f7:a062:3:8000:0:b00:6","136188","宁波")]],"StopReason":{"reason":"unreachable","hop":1}}
    assert summarize(x,"240e:f7:a062:3:8000:0:b00:6")[0]=="收到不可达响应"
    assert parse_json("preamble\n"+json.dumps(x))==x
    assert len(TARGETS)==6 and [t[0] for t in TARGETS]==["宁波移动","宁波电信","宁波联通","宁波移动","杭州电信","宁波联通"]
    assert TARGETS[4][2].startswith("240e") and TARGETS[5][2].startswith("2408")
    icmp_cmd=trace_command(6,TARGETS[4][2],443,"--traceroute --timeout","ICMP")
    tcp_cmd=trace_command(4,TARGETS[2][2],80,"--traceroute --timeout","TCP")
    assert "-T" not in icmp_cmd and "-p" not in icmp_cmd and "-6" in icmp_cmd
    assert tcp_cmd[tcp_cmd.index("-p")+1]=="80" and "-T" in tcp_cmd and "-4" in tcp_cmd
    assert "采用 ICMP" in combined_verdict({"ICMP":("到达目标","CN2"),"TCP":("到达目标","中间骨干证据不足")})
    assert "观测结果不同" in combined_verdict({"ICMP":("到达目标","CN2"),"TCP":("到达目标","163")})
    assert "均观察到" in combined_verdict({"ICMP":("到达目标","CMI"),"TCP":("到达目标","CMI")})
    assert "没有充分" in combined_verdict({"ICMP":None,"TCP":("到达目标","中间骨干证据不足")})
    assert compact_path(["私网","PCCW(AS3491)","*","*","CMI(AS58453)"])==["…","PCCW","…","CMI"]
    assert compact_path(["中国 浙江省 宁波市","中国 浙江 宁波市","日本 东京都 东京","位置未知"],True)==["宁波","日本·东京","…"]
    assert display_width("宁波 A")==6
    print("Self-test: 16 checks passed")

if __name__=="__main__":
    main()
PY

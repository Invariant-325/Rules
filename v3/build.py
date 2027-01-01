"""Compile public rules only. Python 3.11+ and Mihomo. No subscriptions."""
from pathlib import Path
from urllib.request import urlopen, Request
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
import argparse, base64, collections, gzip, hashlib, ipaddress as ip, itertools
import json, os, re, shutil, subprocess, time

V = Path(__file__).resolve().parent
ROOT = V.parent
M = '🧭 手动切换'
S = json.loads((V/'sources.json').read_text('utf8'))
BASELINES = json.loads((V/'baseline.json').read_text('utf8'))
GROUPS = json.loads((V/'compact.json').read_text('utf8'))
UPSTREAM = {'acl':'ACL4SSR/ACL4SSR/master/Clash/', 'bm':'blackmatrix7/ios_rule_script/master/rule/Clash/'}

def require(ok, why):
    if not ok:
        raise ValueError(why)

def write(p, data):
    p.write_text(data, encoding='utf8', newline='\n')

def save(p, doc):
    write(p, json.dumps(doc, ensure_ascii=False, indent=2)+'\n')

def fetch(key):
    src, path = key
    require(re.fullmatch(r'[\w./-]+\.list', path) and '..' not in path and not path.startswith('/'), path)
    if src == 'local':
        require('/' not in path, path)
        data = (ROOT/path).read_bytes()
    else:
        url = 'https://raw.githubusercontent.com/'+UPSTREAM[src]+path
        for attempt in range(3):
            try:
                with urlopen(Request(url, headers={'User-Agent':'public-rules-build/3.1'}),timeout=25) as r:
                    data = r.read(14000000)
                break
            except OSError:
                if attempt==2: raise
                time.sleep(2**attempt)
    require(0<len(data)<14000000, path)
    entries=[]
    for line in data.decode('utf-8-sig').splitlines():
        rule=line.strip()
        if not rule or rule.startswith(('#',';','//')):continue
        kind,sep,rest=rule.partition(',')
        require(sep and kind in ('DOMAIN','DOMAIN-SUFFIX','DOMAIN-KEYWORD','IP-CIDR','IP-CIDR6','IP-ASN','PROCESS-NAME','URL-REGEX'), path)
        if kind not in ('PROCESS-NAME','URL-REGEX'):
            v,*flags=rest.split(',')
            require(v and not re.search(r'[\s"\\]',v) and len(v)<512, path)
            require(not flags or flags==['no-resolve'], path)
            if kind.startswith('IP-CIDR'):
                require(ip.ip_network(v,strict=False).version==(6 if kind=='IP-CIDR6' else 4),path)
            if kind=='IP-ASN':require(v.isdigit(),path)
        entries.append(rule)
    require(entries, path)
    return entries

def ordered(rows,inputs):
    # Keep service exceptions ahead of broad cloud, platform and media rules.
    rules=[inputs[src,path] for _,src,path in rows]
    require(len(rows)==len(BASELINES)==69, 'unexpected source order')
    for row,seq,count in zip(rows,rules,BASELINES):
        require(count*.6<=len(seq)<=max(3*count, count+100), 'check source size '+row[2])
    check={12:'OpenAI.list',44:'SteamCN.list',45:'Steam.list',50:'Xbox.list',61:'Check.list',66:'ChinaMax.list'}
    for i,name in check.items():require(rows[i][2].endswith('/'+name) or rows[i][2]==name,name)
    rules[12]=[r for r in rules[12] if r.startswith(('DOMAIN,','DOMAIN-SUFFIX,')) and any(v in r for v in ('openai','chatgpt','oaistatic','oaiusercontent'))]
    require(len(rules[12])>=10,'OpenAI endpoints')
    shared=[r for r in rules[50] if r.startswith('DOMAIN,') or r.endswith(',xboxlive.cn')]
    order=[0,1,2,3,61,4,5,6,7,8,9,12,'shared',50,10,11,13,14,15,16,17,18,19,20,21,*range(22,50),*range(51,61),*range(62,69)]
    require(sorted(i for i in order if isinstance(i,int))==list(range(69)), 'incomplete order')
    seen=set();suffix=set();keywords=[]
    for i in order:
        group,seq=(rows[11][0],shared) if i=='shared' else (rows[i][0],rules[i])
        for r in seq:
            t,v,*flags=r.split(',')
            if t in ('PROCESS-NAME','URL-REGEX','IP-CIDR6'):continue
            if t.startswith('DOMAIN'):v=v.lower()
            if (t,v) in seen:continue
            seen.add((t,v))
            if t in ('DOMAIN','DOMAIN-SUFFIX'):
                parts=v.split('.')
                if any('.'.join(parts[j:]) in suffix for j in range(len(parts))) or any(k in v for k in keywords):continue
                if t=='DOMAIN-SUFFIX':suffix.add(v)
            if t=='DOMAIN-KEYWORD':keywords.append(v)
            yield group,t,v


def merge(ns):
 out=[]
 for l,h in sorted((int(n.network_address),int(n.broadcast_address)) for n in ns):
  if out and l<=out[-1][1]+1:out[-1]=(out[-1][0],max(h,out[-1][1]))
  else:out.append((l,h))
 return out
def diff(a,b):
 j=0;o=[]
 for l,r in a:
  while j<len(b) and b[j][1]<l:j+=1
  k=j
  while k<len(b) and b[k][0]<=r:
   lo,hi=b[k]
   if lo>l:o.append((l,lo-1))
   l=max(l,hi+1)
   if l>r:break
   k+=1
  if l<=r:o.append((l,r))
 return o
def cidrs(a):return [str(n) for l,r in a for n in ip.summarize_address_range(ip.IPv6Address(l),ip.IPv6Address(r))]

def ipv6(inputs):
    # No direct exceptions outside the reviewed domestic boundary.
    sets={k:[ip.IPv6Network(r.split(',')[1],strict=False) for r in inputs['bm',p] if r.startswith('IP-CIDR6,')] for k,p in S['ipv6'].items()}
    oc=merge([ip.IPv6Network(x) for x in (V/'cn6.txt').read_text('utf8').splitlines()])
    def extract(names):
        return merge([n for x in names.split() for n in sets[x] if n.subnet_of(ip.IPv6Network('2000::/3'))])
    lan=merge(sets['Lan'])
    require(set(cidrs(lan))=={'::/127','fc00::/7','fe80::/10','ff00::/8'},'check LAN')
    common=diff(oc,diff(oc,extract('ChinaIPs ChinaMax CloudCN')))
    rest=diff(oc,common)
    require(merge([ip.IPv6Network(n) for n in cidrs(common)+cidrs(rest)])==oc,'IPv6 boundary')
    yield 'lan',lan,'DIRECT'
    yield 'cn',common,'DIRECT'
    yield 'cn-supplement',rest,'DIRECT'
    used=oc
    for tag,names in [('cloudflare','Cloudflare'),('stun','STUN'),('media','Netflix YouTube Twitch GlobalMedia'),('apps','Telegram Google Apple Naver Yandex MEGA TeamViewer Opera'),('cloud','CloudGlobal AmazonCloud AkamaiCloud')]:
        v=diff(extract(names),used)
        yield tag,v,M
        used=merge([ip.IPv6Network(n) for n in cidrs(used)+cidrs(v)])

def build(exe,out,tmp,inputs):
    rules=[];providers={};files=out/'rule_provider'; files.mkdir(parents=True)
    block=['RULES-V3.1']
    def mrs(tag,kind,values,group):
        require(values and tag not in providers,tag)
        raw=tmp/(tag+'.txt'); target=files/(tag+'.mrs'); decoded=tmp/(tag+'.back')
        write(raw,'\n'.join(values)+'\n')
        for fmt,src,dest in [('text',raw,target),('mrs',target,decoded)]:
            subprocess.run([exe,'convert-ruleset',kind,fmt,str(src),str(dest)],check=True,stdout=subprocess.DEVNULL,timeout=60)
        restored=decoded.read_text('utf8').splitlines()
        if kind=='domain':
            def minimal(vals):
                s=set(vals)
                return {x for x in s if not any('+.'+'.'.join(x.removeprefix('+.').split('.')[k:]) in s for k in range(int(x.startswith('+.')),len(x.removeprefix('+.').split('.'))))}
            require(minimal(restored)==minimal(values),tag)
        else:
            def ranges(xs):
                n=[ip.ip_network(x,strict=False) for x in xs]
                return [merge([z for z in n if z.version==i]) for i in (4,6)]
            require(ranges(values)==ranges(restored),tag)
        data=target.read_bytes()
        providers[tag]=dict(type='file',behavior=kind,format='mrs',path='./rule_provider/'+tag+'.mrs')
        block.append('\t'.join(('M',tag,kind,hashlib.sha256(data).hexdigest(),base64.b64encode(data).decode())))
        rules.append('RULE-SET,'+tag+','+group+(',no-resolve' if kind=='ipcidr' else ''))
    for tag,v,policy in ipv6(inputs):mrs('bm6-'+tag,'ipcidr',cidrs(v),policy)
    rules.extend(['IP-CIDR6,2000::/3,'+M+',no-resolve','IP-CIDR6,::/0,REJECT,no-resolve'])
    seq=list(ordered(S['lists'],inputs))
    require(100000<len(seq)<300000,'unexpected rule count')
    for j,(g,chunk) in enumerate(itertools.groupby(seq,lambda e:e[0])):
        parts={'domain':[],'other':[],'ipcidr':[]}
        for _,t,v in chunk:parts['domain' if t in ('DOMAIN','DOMAIN-SUFFIX') else 'ipcidr' if t=='IP-CIDR' else 'other'].append((t,v))
        for kind,entries in parts.items():
            if kind=='other' or len(entries)<64:
                rules.extend(t+','+v+','+g+(',no-resolve' if t.startswith('IP-') else '') for t,v in entries)
            else:
                mrs('v3-%02d-%s'%(j,kind),kind,[('+.' if t=='DOMAIN-SUFFIX' else '')+v for t,v in entries],g)
    rules+=['GEOSITE,geolocation-!cn,🚀 节点选择','MATCH,🐟 漏网之鱼']
    block.extend('R\t'+rule for rule in rules)
    payload=('\n'.join(block)+'\n').encode()
    payload+=('END\t'+hashlib.sha256(payload).hexdigest()+'\n').encode()
    with (out/'rules.gz').open('wb') as dest:
        with gzip.GzipFile(filename='',mode='wb',fileobj=dest,mtime=0,compresslevel=6) as stream:stream.write(payload)
    save(out/'rules.yaml',{'rule-providers':providers,'rules':rules})
    compact=[]
    for r in rules:
        cols=r.split(',');pos=1 if cols[0]=='MATCH' else 2
        cols[pos]=GROUPS['mapping'].get(cols[pos],cols[pos])
        compact.append(','.join(cols))
    save(out/'compact.yaml',{'proxy-groups':GROUPS['proxy-groups'],'rule-providers':providers,'rules':compact})
    save(out/'stats.json',{'sources':len(inputs),'providers':len(providers),'rules':len(rules),'non_v6_entries':len(seq)})
    print('Validated',len(inputs),'lists,',len(providers),'MRS,',len(rules),'rules')

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('mihomo')
    args=parser.parse_args()
    targets=sorted({(s,p) for _,s,p in S['lists']}|{('bm',v) for v in S['ipv6'].values()})
    with ThreadPoolExecutor(5) as pool:inputs=dict(zip(targets,pool.map(fetch,targets)))
    with TemporaryDirectory(dir=V) as folder:
        temp=Path(folder)
        build(args.mihomo,temp/'dist',temp,inputs)
        if (V/'dist').exists():shutil.rmtree(V/'dist')
        shutil.move(temp/'dist', V/'dist')

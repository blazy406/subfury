import requests
import socket
import pyfiglet
import time
text = pyfiglet.figlet_format("SubFury")
print(text)
print("  [ Written by blazy with assist of claude code ]\n")
domain = input("* Enter a Domain : ") .strip()
subdomains = """www,api,admin,web,dev,staging,portal,core,stage,login,oauth,auth,git,store,media,files,vpn,beta,app,cdn,sandbox,uploads,mail,remote,image,new,legacy,v1,v2,v3,cloud,access,debug,phpinfo,php,internal,database,data,bucket,s3,blog,shop,backup,github,rdp,ssh,gitlab,jira,confluence,sentry,datadog,prometheus,grafana,vault,consul,terraform,us-east,us-west,eu-central,ap-southeast,ap-northeast,global,hr,finance,legal,sales,marketing,operations,support,devops,security,infrastructure,product,wip,experimental,canary,alpha,edge,origin,cache,customers,client,partner,legacy-v2,legacy-v3,old,retired,deprecated,archive,calendar,carddav,caldav,sip,xmpp,jabber,us-east,us-west,eu-central,ap-southeast,ap-northeast,global,europe,asia,london,paris,frankfurt,singapore,tokyo,sydney,wip,experimental,canary,alpha,feature-flag,preview-dev,preview-staging,product,design,engineering,research,integration,proxy,gateway,balancer,anycast,carddav,caldav,in,cache,edgenode,originpull,customers,client,partner,support,help,success,care,experience,legacy-v2,legacy-v3,old,retired,deprecated,archive,calendar,carddav,caldav,sip,xmpp,jabber,us-east,us-west,eu-central,ap-southeast,ap-northeast,europe,asia,london,paris,frankfurt,singapore,tokyo,sydney""".replace("\n", "").split(",")
print(f"\nEnumerating Subdomains For {domain}...\n")

targets = set()
        
def fetch_hackertarget(d):
    try:
        r = requests.get(f"https://api.hackertarget.com/hostsearch/?q={d}", timeout=15)
        if r.status_code == 200:
            for line in r.text.splitlines():
                if "," in line:
                    targets.add(line.split(",")[0].strip())
    except (requests.RequestException, ValueError):
        pass

def fetch_crtsh(d):
    try:
        r = requests.get(f"https://crt.sh/?q=%.{d}&output=json", timeout=15)
        if r.status_code == 200:
            for entry in r.json():
                for sub in entry.get("name_value", "").split("\n"):
                    if d in sub and "*" not in sub:
                        targets.add(sub.strip())
    except (requests.RequestException, ValueError):
        pass


def fetch_threatcrowd(d):
    try:
        r = requests.get(f"https://www.threatcrowd.org/searchApi/v2/domain/report/?domain={d}", timeout=15)
        if r.status_code == 200:
            for sub in r.json().get("subdomains", []):
                if d in sub:
                    targets.add(sub)
    except (requests.RequestException, ValueError):
        pass

def fetch_certspotter(d):
    try:
        r = requests.get(f"https://api.certspotter.com/v1/issuances?domain={d}&include_subdomains=true&expand=dns_names", timeout=15)
        if r.status_code == 200:
            for entry in r.json():
                for name in entry.get("dns_names", []):
                    if d in name and "*" not in name:
                        targets.add(name.strip())
    except (requests.RequestException, ValueError):
        pass

def fetch_alienvault(d):
    try:
        r = requests.get(f"https://otx.alienvault.com/api/v1/indicators/domain/{d}/passive_dns", timeout=15)
        if r.status_code == 200:
            for entry in r.json().get("passive_dns", []):
                hostname = entry.get("hostname", "")
                if d in hostname and "*" not in hostname:
                    targets.add(hostname.strip())
    except (requests.RequestException, ValueError):
        pass

def fetch_wayback(d):
    try:
        r = requests.get(f"http://web.archive.org/cdx/search/cdx?url=*.{d}/*&output=text&fl=original&collapse=urlkey", timeout=15)
        if r.status_code == 200:
            for line in r.text.splitlines():
                host = line.split("/")[2] if "://" in line else ""
                if d in host and "*" not in host:
                    targets.add(host.strip())
    except (requests.RequestException, ValueError):
        pass

def fetch_bufferover(d):
    try:
        r = requests.get(f"https://dns.bufferover.run/dns?q={d}", timeout=15)
        if r.status_code == 200:
            data = r.json()
            for entry in (data.get("FDNS_A", []) or []) + (data.get("RDNS", []) or []):
                host = entry.split(",")[-1].strip() if "," in entry else entry.strip()
                if d in host and "*" not in host:
                    targets.add(host)
    except (requests.RequestException, ValueError):
        pass

def fetch_anubis(d):
    try:
        r = requests.get(f"https://jldc.me/anubis/subdomains/{d}", timeout=15)
        if r.status_code == 200:
            for sub in r.json():
                if d in sub and "*" not in sub:
                    targets.add(sub.strip())
    except (requests.RequestException, ValueError):
        pass

def fetch_rapiddns(d):
    try:
        r = requests.get(f"https://rapiddns.io/subdomain/{d}?full=1", timeout=15)
        if r.status_code == 200:
            for line in r.text.splitlines():
                if d in line and "<td>" in line:
                    host = line.strip().replace("<td>", "").replace("</td>", "")
                    if d in host and "*" not in host:
                        targets.add(host)
    except (requests.RequestException, ValueError):
        pass

def fetch_sonar(d):
    try:
        r = requests.get(f"https://sonar.omnisint.io/subdomains/{d}", timeout=15)
        if r.status_code == 200:
            for sub in r.json():
                if d in sub and "*" not in sub:
                    targets.add(sub.strip())
    except (requests.RequestException, ValueError):
        pass

def fetch_riddler(d):
    try:
        r = requests.get(f"https://riddler.io/search/exportcsv?q=pld:{d}", timeout=15)
        if r.status_code == 200:
            for line in r.text.splitlines():
                host = line.strip().split(",")[0] if "," in line else line.strip()
                if d in host and "*" not in host:
                    targets.add(host)
    except (requests.RequestException, ValueError):
        pass

def fetch_sublist3r(d):
    try:
        r = requests.get(f"https://api.sublist3r.com/search.php?domain={d}", timeout=15)
        if r.status_code == 200:
            for sub in r.json():
                if d in sub and "*" not in sub:
                    targets.add(sub.strip())
    except (requests.RequestException, ValueError):
        pass

def fetch_certspotter_extra(d):
    try:
        r = requests.get(f"https://api.certspotter.com/v1/issuances?domain={d}&include_subdomains=true", timeout=15)
        if r.status_code == 200:
            for entry in r.json():
                for name in entry.get("dns_names", []):
                    if d in name and "*" not in name:
                        targets.add(name.strip())
    except (requests.RequestException, ValueError):
        pass

print("[*] Querying passive APIs...")
fetch_hackertarget(domain)
fetch_crtsh(domain)
fetch_threatcrowd(domain)
fetch_certspotter(domain)
fetch_alienvault(domain)
fetch_wayback(domain)
fetch_bufferover(domain)
fetch_anubis(domain)
fetch_rapiddns(domain)
fetch_sonar(domain)
fetch_riddler(domain)
fetch_sublist3r(domain)
fetch_certspotter_extra(domain)

for target in sorted(targets):
    print(f"{target}")
for sub in subdomains:
      target = f"{sub}.{domain}"
      try:
          socket.gethostbyname(target)
          targets.add(target)   # <-- was missing
      except (socket.gaierror, socket.herror, socket.timeout, OSError):
          pass
    
print()  
print(f"Found {len(targets)} Domains")

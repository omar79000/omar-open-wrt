#!/usr/bin/env python3
import argparse, difflib, gzip, hashlib, json, os, re, shutil, struct, subprocess, tarfile
from pathlib import Path
WIFI=re.compile(r"(mt76|mediatek|mt7915|wireless|wifi|wlan|regulatory|cfg80211|mac80211|firmware)",re.I)
CAL=re.compile(r"(eeprom|calib|factory|nvram|art|boarddata)",re.I)
SECRET=re.compile(r'(?im)^(\s*option\s+(?:key|password|sae_password|wpa_psk|private_key)\s+).*$')
MAC=re.compile(r'(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b')
def cmd(a,check=False): return subprocess.run(a,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=check).stdout
def digest(p):
 h=hashlib.sha256()
 with open(p,"rb") as f:
  for b in iter(lambda:f.read(1048576),b""): h.update(b)
 return h.hexdigest()
def extract(src,dst):
 dst.mkdir(parents=True,exist_ok=True)
 with tarfile.open(src,"r:*") as tf:
  for m in tf.getmembers():
   t=(dst/m.name).resolve()
   if t!=dst.resolve() and not str(t).startswith(str(dst.resolve())+os.sep): raise RuntimeError("Unsafe archive path: "+m.name)
  tf.extractall(dst,filter="data")
def find(root,name):
 a=[p for p in root.rglob(name) if p.is_file()]
 return a[0] if a else None
def elf_inventory(root,out):
 rows={}
 dest=out/"elf"; dest.mkdir(exist_ok=True)
 for p in sorted(root.rglob("*.ko")):
  rel=p.relative_to(root).as_posix()
  key=rel.replace("/","__")
  commands={"header":["readelf","-hW",str(p)],"sections":["readelf","-SW",str(p)],"symbols":["readelf","-Ws",str(p)],"relocations":["readelf","-rW",str(p)],"notes":["readelf","-n",str(p)],"comment":["readelf","-p",".comment",str(p)]}
  evidence={}
  for label,args in commands.items():
   result=cmd(args)
   (dest/(key+"."+label+".txt")).write_text(result)
   evidence[label+"_sha256"]=hashlib.sha256(result.encode()).hexdigest()
  symtext=cmd(["readelf","-Ws",str(p)])
  symbols=[]
  for line in symtext.splitlines():
   m=re.match(r"\s*\d+:\s+(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)",line)
   if m:
    value,size,typ,binding,vis,ndx,name=m.groups()
    symbols.append({"name":name.strip(),"value":int(value,16),"size":int(size),"type":typ,"binding":binding,"visibility":vis,"section":ndx})
  evidence["symbol_count"]=len(symbols)
  evidence["symbols_sha256"]=hashlib.sha256(json.dumps(sorted(symbols,key=lambda z:(z["name"],z["type"],z["binding"],z["section"])),sort_keys=True).encode()).hexdigest()
  evidence["symbols"]=symbols
  imports=sorted(set(z["name"] for z in symbols if z["binding"]=="GLOBAL" and z["section"]=="UND" and z["name"]))
  evidence["imports"]=imports
  evidence["imports_sha256"]=hashlib.sha256(json.dumps(imports).encode()).hexdigest()
  section_data={}
  raw=Path(p).read_bytes()
  for line in (dest/(key+".sections.txt")).read_text(errors="replace").splitlines():
   sm=re.match(r"\s*\[\s*(\d+)\]\s+(\S+)\s+(\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)",line)
   if sm:
    index,name,stype,address,offset,size=sm.groups()
    if stype!="NOBITS":
     start=int(offset,16); length=int(size,16); blob=raw[start:start+length]
     section_data[name]={"bytes":length,"sha256":hashlib.sha256(blob).hexdigest()}
     if name==".text" and p.name in {"mt7915e.ko","mt76.ko","mt76-connac-lib.ko","mac80211.ko","cfg80211.ko"}:
      text_dir=out/"text-sections"; text_dir.mkdir(exist_ok=True)
      (text_dir/(key+".text.bin")).write_bytes(blob)
  evidence["section_data"]=section_data
  evidence["comment_sha256"]=hashlib.sha256(cmd(["readelf","-p",".comment",str(p)]).encode()).hexdigest()
  if p.name in {"mt7915e.ko","mt76.ko","mt76-connac-lib.ko","mac80211.ko","cfg80211.ko"}:
   dis=cmd(["mipsel-linux-gnu-objdump","-drwC",str(p)])
   dis_dir=out/"disassembly"; dis_dir.mkdir(exist_ok=True)
   (dis_dir/(key+".objdump.txt")).write_text(dis)
  rows[rel]=evidence
 return rows
def parse_regulatory_db(path):
 data=Path(path).read_bytes()
 if len(data)<8: return {"available":False,"error":"file too short"}
 magic,version=struct.unpack_from(">II",data,0)
 if magic!=0x52474442: return {"available":False,"error":f"unexpected magic {magic:#x}"}
 if version!=20: return {"available":False,"error":f"unsupported regulatory.db version {version}"}
 countries={}
 off=8
 while off+4<=len(data):
  alpha=data[off:off+2]
  if alpha!=b"00" and not re.fullmatch(rb"[A-Z]{2}",alpha): break
  collection=struct.unpack_from(">H",data,off+2)[0]*4
  if collection+4>len(data) or data[collection]!=3 or data[collection+3]!=0 or data[collection+1]>64: break
  count=data[collection+1]
  dfs=data[collection+2]
  rules=[]
  for j in range(count):
   ptr=collection+4+j*2
   if ptr+2>len(data): raise ValueError("truncated country rule collection")
   rule_off=struct.unpack_from(">H",data,ptr)[0]*4
   if rule_off+16>len(data): raise ValueError("invalid version-20 rule pointer")
   rule_len,flags,eirp=struct.unpack_from(">BBH",data,rule_off)
   start_khz,end_khz,max_bw_khz=struct.unpack_from(">III",data,rule_off+4)
   if rule_len<16 or rule_len>len(data)-rule_off: raise ValueError("invalid regulatory rule length")
   rules.append({"start_khz":start_khz,"end_khz":end_khz,"max_bw_khz":max_bw_khz,"max_antenna_gain_cdbi":0,"max_eirp_cdbm":eirp,"flags":flags,"rule_len":rule_len})
  countries[alpha.decode("ascii")]={"dfs_region":dfs,"rules":sorted(rules,key=lambda z:(z["start_khz"],z["end_khz"],z["max_bw_khz"],z["flags"],z["max_eirp_cdbm"]))}
  off+=4
 if not countries: return {"available":False,"error":"no valid country records found"}
 return {"available":True,"version":version,"country_count":len(countries),"signature_length":None,"country_table_end":off,"sha256":hashlib.sha256(data).hexdigest(),"countries":countries}
def extract_kernel_config(kernel):
 data=Path(kernel).read_bytes()
 start=data.find(b"IKCFG_ST")
 if start<0: return None
 end=data.find(b"IKCFG_ED",start+8)
 if end<0: return None
 try:
  return gzip.decompress(data[start+8:end]).decode("utf-8",errors="replace")
 except Exception:
  return None

def extract_device_trees(kernel,out,label):
 dest=out/label/"device-tree"; dest.mkdir(parents=True,exist_ok=True)
 if not kernel: return {"available":False,"items":[]}
 data=Path(kernel).read_bytes()
 found=[]; pos=0
 while True:
  pos=data.find(b"\xd0\x0d\xfe\xed",pos)
  if pos<0: break
  if pos+40<=len(data):
   total=struct.unpack_from(">I",data,pos+4)[0]
   version=struct.unpack_from(">I",data,pos+20)[0]
   struct_off=struct.unpack_from(">I",data,pos+8)[0]
   strings_off=struct.unpack_from(">I",data,pos+12)[0]
   if 40<=total<=len(data)-pos and 16<=version<=20 and 40<=struct_off<total and 40<=strings_off<total:
    blob=data[pos:pos+total]
    sha=hashlib.sha256(blob).hexdigest()
    if all(x["sha256"]!=sha for x in found):
     name=f"dtb-{len(found):02d}-{sha[:12]}"
     dtb=dest/(name+".dtb"); dtb.write_bytes(blob)
     dts=dest/(name+".dts")
     result=subprocess.run(["dtc","-I","dtb","-O","dts","-o",str(dts),str(dtb)],text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
     if result.returncode:
      (dest/(name+".dtc.log")).write_text(result.stdout)
     textdata=dts.read_text(errors="replace") if dts.exists() else ""
     compatible=re.findall(r'compatible\s*=\s*((?:"[^"]+"\s*,?\s*)+);',textdata)
     model=re.findall(r'model\s*=\s*"([^"]+)"',textdata)
     if not compatible and not model:
      dtb.unlink(missing_ok=True)
      if dts.exists(): dts.unlink()
      pos+=4
      continue
     found.append({"name":name,"offset":pos,"bytes":len(blob),"sha256":sha,"dts":dts.name if dts.exists() else None,"model":model[:4],"compatible":compatible[:4],"dtc_ok":dts.exists()})
  pos+=4
 items=[]
 for item in found:
  items.append(item)
  if item.get("dts"):
   txt=(dest/item["dts"]).read_text(errors="replace")
   relevant=[line.strip() for line in txt.splitlines() if re.search(r'power-limits|txpower|eeprom|nvmem|factory|mediatek,|wifi@|wlan',line,re.I)]
   (dest/(item["name"]+".radio-relevant.txt")).write_text("\n".join(relevant)+"\n")
 result={"available":bool(items),"items":items,"count":len(items)}
 (dest/"inventory.json").write_text(json.dumps(result,indent=2,sort_keys=True))
 return result

def scan(label,image,base,out):
 arc=base/label/"archive"; root=base/label/"rootfs"; extract(image,arc)
 r=find(arc,"root"); k=find(arc,"kernel")
 if not r: raise RuntimeError(label+": no root component in image archive")
 (out/(label+"-components.tsv")).write_text("Path\tBytes\tSHA256\n"+"".join(f"{p.relative_to(arc)}\t{p.stat().st_size}\t{digest(p)}\n" for p in sorted(arc.rglob("*")) if p.is_file()))
 (out/(label+"-squashfs.txt")).write_text(cmd(["unsquashfs","-s",str(r)]))
 root.mkdir(parents=True,exist_ok=True); log=cmd(["unsquashfs","-no-progress","-d",str(root),str(r)])
 (out/(label+"-extract.log")).write_text(log)
 if not any(root.iterdir()): raise RuntimeError(label+": squashfs extraction failed")
 manifest={}
 for p in root.rglob("*"):
  if p.is_file() and not p.is_symlink():
   q=p.relative_to(root).as_posix()
   if q == "etc/uci-defaults/99-vikoomlink-dumb-ap": continue
   manifest[q]={"size":p.stat().st_size,"sha256":digest(p)}
 d=out/label; d.mkdir(exist_ok=True)
 (d/"rootfs-file-hashes.json").write_text(json.dumps(manifest,indent=2,sort_keys=True))
 regdb_path=root/"lib/firmware/regulatory.db"
 regulatory_db=None
 if regdb_path.is_file():
  shutil.copy2(regdb_path,d/"regulatory.db")
  regulatory_db=parse_regulatory_db(regdb_path)
  (d/"regulatory-db.json").write_text(json.dumps(regulatory_db,indent=2,sort_keys=True))
 kernel_config=extract_kernel_config(k) if k else None
 device_tree=extract_device_trees(k,out,label)
 if kernel_config is not None:
  (d/"kernel-config.txt").write_text(kernel_config)
  enabled=sorted(line for line in kernel_config.splitlines() if re.match(r"^CONFIG_[A-Za-z0-9_]+=[ym]$",line))
  enabled_md5=hashlib.md5(("\n".join(enabled)+"\n").encode()).hexdigest()
  relevant=[line for line in kernel_config.splitlines() if re.match(r"^CONFIG_[A-Za-z0-9_]+=",line) and re.search(r"WLAN|CFG80211|MAC80211|MT76|MT7915|REGULATORY|RFKILL|DEBUG_FS|DEBUG_KERNEL|THERMAL|HWMON|RELAY|CRYPTO|PREEMPT|MODVERSIONS|IKCONFIG|NETLINK",line,re.I)]
  (d/"kernel-config-wireless-relevant.txt").write_text("\n".join(relevant)+"\n")
  kernel_config_meta={"sha256":hashlib.sha256(kernel_config.encode()).hexdigest(),"enabled_options_md5":enabled_md5,"enabled_option_count":len(enabled),"available":True}
 else:
  (d/"kernel-config-status.txt").write_text("No embedded IKCONFIG_ST/IKCONFIG_ED configuration could be extracted from the kernel component.\n")
  kernel_config_meta={"available":False}
 packages=[]
 for st in (root/"lib/apk/db/installed",root/"usr/lib/apk/db/installed",root/"usr/lib/opkg/status",root/"var/lib/opkg/status"):
  if st.exists():
   for block in re.split(r"\n\s*\n",st.read_text(errors="replace")):
    n=re.search(r"(?m)^"+("P:" if st.name=="installed" else "Package:\s*") + r"\s*(.+)$",block)
    v=re.search(r"(?m)^"+("V:" if st.name=="installed" else "Version:\s*") + r"\s*(.+)$",block)
    if n: packages.append((n.group(1).strip(),v.group(1).strip() if v else ""))
   break
 (d/"packages.tsv").write_text("Package\tVersion\n"+"".join(f"{n}\t{v}\n" for n,v in sorted(packages)))
 cfg=root/"etc/config/wireless"
 if cfg.exists():
  s=SECRET.sub(r"\1<REDACTED>",cfg.read_text(errors="replace")); s=MAC.sub("<REDACTED-MAC>",s)
  (d/"wireless-config-redacted.txt").write_text(s)
 rel=root/"etc/openwrt_release"
 if rel.exists(): (d/"openwrt-release.txt").write_text(rel.read_text(errors="replace"))
 wifi=[]; cal=[]
 for q,m in sorted(manifest.items()):
  p=root/q
  if WIFI.search(q): wifi.append((q,m["size"],m["sha256"]))
  if CAL.search(q): cal.append((q,m["size"],m["sha256"],cmd(["file","-b",str(p)]).strip()))
 (d/"wifi-driver-firmware-regulatory.tsv").write_text("Path\tBytes\tSHA256\n"+"".join(f"{a}\t{b}\t{c}\n" for a,b,c in wifi))
 (d/"calibration-factory-metadata-only.tsv").write_text("Path\tBytes\tSHA256\tFileType\n"+"".join(f"{a}\t{b}\t{c}\t{z}\n" for a,b,c,z in cal))
 # Search readable rootfs text for radio power/regulatory configuration; omit the rejected script entirely.
 radio_re=re.compile(r"(?i)tx\s*power|txpower|tx[_-]pwr|max[_-]?eirp|power[_-]?limit|antenna[_-]?gain|regulatory\.db|country\s*=|htmode|channel\s*=|cell_density|disassoc_low_ack")
 radio_hits=[]
 for p in sorted(root.rglob("*")):
  if not p.is_file() or p.is_symlink() or p.relative_to(root).as_posix()=="etc/uci-defaults/99-vikoomlink-dumb-ap" or p.stat().st_size>512000: continue
  raw=p.read_bytes()
  if b"\x00" in raw: continue
  for no,line in enumerate(raw.decode("utf-8",errors="replace").splitlines(),1):
   if radio_re.search(line):
    clean=SECRET.sub(r"\1<REDACTED>",line)
    clean=MAC.sub("<REDACTED-MAC>",clean)
    radio_hits.append(f"{p.relative_to(root).as_posix()}:{no}: {clean.strip()}")
 (d/"radio-source-search.txt").write_text("\n".join(radio_hits)+"\n")
 # Preserve relevant Wi-Fi initialization scripts for direct review; redact MACs and secrets.
 for rel in ["etc/hotplug.d/firmware/11-mt76-caldata","etc/hotplug.d/ieee80211/10_fix_wifi_mac","etc/board.d/01_leds","etc/board.d/02_network"]:
  p=root/rel
  if p.is_file():
   txt=p.read_text(errors="replace")
   txt=SECRET.sub(r"\1<REDACTED>",txt); txt=MAC.sub("<REDACTED-MAC>",txt)
   dest=d/(rel.replace("/","__")+".txt"); dest.write_text(txt)
 uci_defaults=root/"etc/uci-defaults"
 if uci_defaults.is_dir():
  for p in sorted(uci_defaults.iterdir()):
   if p.is_file() and p.name != "99-vikoomlink-dumb-ap" and p.stat().st_size<100000:
    txt=p.read_text(errors="replace")
    txt=SECRET.sub(r"\1<REDACTED>",txt); txt=MAC.sub("<REDACTED-MAC>",txt)
    (d/("uci-default__"+p.name+".txt")).write_text(txt)
 elf=elf_inventory(root,d)
 (d/"elf-inventory.json").write_text(json.dumps(elf,indent=2,sort_keys=True))
 mods=[]
 for p in sorted(root.rglob("*.ko")):
  fields={}
  for field in ["vermagic","srcversion","version"]:
   fields[field]=cmd(["modinfo","-F",field,str(p)]).strip()
  mods.append({"path":p.relative_to(root).as_posix(),**fields,"bytes":p.stat().st_size,"sha256":digest(p)})
 (d/"kernel-module-metadata.json").write_text(json.dumps(mods,indent=2))
 if not (root/"etc/config/wireless").exists():
  (d/"wireless-config-status.txt").write_text("No /etc/config/wireless is embedded; inspect first-boot defaults and runtime-generated configuration.\n")
 if k:
  ss=cmd(["strings",str(k)])
  (d/"kernel-wireless-strings.txt").write_text("\n".join(x for x in ss.splitlines() if WIFI.search(x))[:100000])
  build_lines=[line for line in ss.splitlines() if re.search(r"Linux version|gcc version|GCC:|clang version|Build date|#1 |OpenWrt|r[0-9]+-",line,re.I)]
  (d/"kernel-build-strings.txt").write_text("\n".join(build_lines[:500])+"\n")
  (d/"kernel-build-strings-all-count.txt").write_text(f"total_strings={len(ss.splitlines())}\nmatched_build_strings={len(build_lines)}\n")
 return {"manifest":manifest,"packages":packages,"kernel":({"bytes":k.stat().st_size,"sha256":digest(k)} if k else None),"kernel_config":kernel_config_meta,"device_tree":device_tree,"regulatory_db":regulatory_db,"elf":elf,"sha":digest(image),"bytes":Path(image).stat().st_size}
def main():
 ap=argparse.ArgumentParser(); ap.add_argument("--custom",required=True); ap.add_argument("--official",required=True); ap.add_argument("--out",required=True); a=ap.parse_args()
 out=Path(a.out); out.mkdir(parents=True,exist_ok=True); base=out/"work"; base.mkdir(exist_ok=True)
 x=scan("modified",a.custom,base,out); y=scan("official",a.official,base,out)
 dt_compare={"modified_count":x["device_tree"]["count"],"official_count":y["device_tree"]["count"],"matches":[]}
 mx=x["device_tree"]["items"]; oy=y["device_tree"]["items"]
 for a1 in mx:
  candidates=[b1 for b1 in oy if set(a1.get("compatible",[])) & set(b1.get("compatible",[]))]
  if not candidates and len(mx)==1 and len(oy)==1: candidates=oy
  if candidates:
   b1=candidates[0]; entry={"modified":a1,"official":b1}
   if a1.get("dts") and b1.get("dts"):
    dm=(out/"modified"/"device-tree"/a1["dts"]).read_text(errors="replace").splitlines()
    do=(out/"official"/"device-tree"/b1["dts"]).read_text(errors="replace").splitlines()
    diff=list(difflib.unified_diff(do,dm,fromfile="official "+b1["name"],tofile="modified "+a1["name"],n=3))
    diffpath=out/("device-tree-"+a1["name"]+"-vs-"+b1["name"]+".diff")
    diffpath.write_text("\n".join(diff)+"\n")
    entry["dts_identical"]=dm==do
    entry["diff_file"]=diffpath.name
   dt_compare["matches"].append(entry)
 (out/"device-tree-comparison.json").write_text(json.dumps(dt_compare,indent=2,sort_keys=True))

 elf_compare={}
 for path in sorted(set(x["elf"])|set(y["elf"])):
  left=x["elf"].get(path); right=y["elf"].get(path)
  elf_compare[path]={"present_modified":left is not None,"present_official":right is not None}
  if left and right:
   elf_compare[path]["symbol_inventory_identical"]=left["symbols_sha256"]==right["symbols_sha256"]
   elf_compare[path]["symbol_count_modified"]=left["symbol_count"]
   elf_compare[path]["symbol_count_official"]=right["symbol_count"]
   elf_compare[path]["imports_identical"]=left["imports_sha256"]==right["imports_sha256"]
   elf_compare[path]["imports_modified_only"]=sorted(set(left["imports"])-set(right["imports"]))
   elf_compare[path]["imports_official_only"]=sorted(set(right["imports"])-set(left["imports"]))
   for section in [".text",".rodata",".rodata.str1.4",".modinfo",".data",".gnu.linkonce.this_module"]:
    ls=left["section_data"].get(section); rs=right["section_data"].get(section)
    elf_compare[path][section+"_identical"]=(ls is not None and rs is not None and ls["sha256"]==rs["sha256"])
    elf_compare[path][section+"_modified_bytes"]=ls["bytes"] if ls else None
    elf_compare[path][section+"_official_bytes"]=rs["bytes"] if rs else None
   for field in ["header_sha256","sections_sha256","symbols_sha256","relocations_sha256","notes_sha256"]:
    elf_compare[path][field+"_identical"]=left[field]==right[field]
 (out/"kernel-module-elf-comparison.json").write_text(json.dumps(elf_compare,indent=2,sort_keys=True))
 # Compare selected MT7915/MT76 power-path functions by matching code anchors in stripped official modules.
 function_targets={
  "lib/modules/6.12.87/mt7915e.ko":["mt7915_init_txpower","mt7915_eeprom_get_target_power","mt7915_eeprom_get_power_delta","mt7915_mcu_set_txpower_sku","mt7915_mcu_set_txpower_frame","mt7915_update_channel"],
  "lib/modules/6.12.87/mt76.ko":["mt76_get_rate_power_limits","mt76_find_power_limits_node","mt76_get_power_bound","mt76_get_txpower","mt76_init_sar_power","mt76_update_channel"]
 }
 function_compare={}
 for module,names in function_targets.items():
  left=x["elf"].get(module); right=y["elf"].get(module)
  if not left or not right: continue
  key=module.replace("/","__")+".text.bin"
  lm=(out/"modified"/"text-sections"/key).read_bytes()
  ro=(out/"official"/"text-sections"/key).read_bytes()
  for name in names:
   sym=next((z for z in left["symbols"] if z["name"]==name and z["type"]=="FUNC" and z["section"]=="1"),None)
   if not sym: continue
   start=sym["value"]; size=sym["size"]; body=lm[start:start+size]
   found=ro.find(body[:32]) if len(body)>=32 else -1
   anchor_len=32
   if found<0:
    anchor_len=16; found=ro.find(body[:16])
   if found<0:
    anchor_len=8; found=ro.find(body[:8])
   if found<0:
    function_compare[module+":"+name]={"available":False,"reason":"no unique code anchor found","modified_offset":start,"bytes":size}
    continue
   candidates=[]; pos=found
   while pos>=0:
    candidates.append(pos); pos=ro.find(body[:anchor_len],pos+1)
   if len(candidates)>1:
    found=min(candidates,key=lambda q:abs(q-start))
   other=ro[found:found+size]
   a_words=[body[i:i+4] for i in range(0,len(body),4)]
   b_words=[other[i:i+4] for i in range(0,len(other),4)]
   sm=difflib.SequenceMatcher(None,a_words,b_words,autojunk=False)
   matched=sum(n for _,_,n in sm.get_matching_blocks())
   function_compare[module+":"+name]={"available":True,"modified_offset":start,"official_offset":found,"offset_delta":found-start,"bytes":size,"anchor_bytes":anchor_len,"anchor_matches":len(candidates),"identical":body==other,"matching_instruction_words":matched,"total_instruction_words":len(a_words),"similarity":round(sm.ratio(),6)}
 (out/"radio-power-function-comparison.json").write_text(json.dumps(function_compare,indent=2,sort_keys=True))
 config_compare={"modified_available":x["kernel_config"]["available"],"official_available":y["kernel_config"]["available"]}
 if x["kernel_config"]["available"] and y["kernel_config"]["available"]:
  cm=(out/"modified"/"kernel-config.txt").read_text(errors="replace")
  co=(out/"official"/"kernel-config.txt").read_text(errors="replace")
  def config_map(value):
   result={}
   for line in value.splitlines():
    m=re.match(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$",line)
    if m: result[m.group(1)]=m.group(2)
    else:
     m=re.match(r"^# (CONFIG_[A-Za-z0-9_]+) is not set$",line)
     if m: result[m.group(1)]="n"
   return result
  mc,oc=config_map(cm),config_map(co)
  diffs=[]
  for name in sorted(set(mc)|set(oc)):
   if mc.get(name,"<absent>")!=oc.get(name,"<absent>"):
    diffs.append((name,mc.get(name,"<absent>"),oc.get(name,"<absent>")))
  (out/"kernel-config-differences.tsv").write_text("Option\tModified\tOfficial\n"+"".join(f"{a}\t{b}\t{c}\n" for a,b,c in diffs))
  relevant=[z for z in diffs if re.search(r"WLAN|CFG80211|MAC80211|MT76|MT7915|REGULATORY|RFKILL|DEBUG_FS|DEBUG_KERNEL|THERMAL|HWMON|RELAY|CRYPTO|PREEMPT|MODVERSIONS|IKCONFIG|NETLINK",z[0],re.I)]
  (out/"kernel-config-wireless-differences.tsv").write_text("Option\tModified\tOfficial\n"+"".join(f"{a}\t{b}\t{c}\n" for a,b,c in relevant))
  config_compare.update({"different_options":len(diffs),"wireless_relevant_differences":len(relevant),"modified_enabled_options_md5":x["kernel_config"]["enabled_options_md5"],"official_enabled_options_md5":y["kernel_config"]["enabled_options_md5"]})
 (out/"kernel-config-comparison.json").write_text(json.dumps(config_compare,indent=2,sort_keys=True))
 radio_m=(out/"modified"/"radio-source-search.txt").read_text(errors="replace").splitlines()
 radio_o=(out/"official"/"radio-source-search.txt").read_text(errors="replace").splitlines()
 (out/"radio-source-search-diff.txt").write_text("\n".join(difflib.unified_diff(radio_o,radio_m,fromfile="official radio-related text",tofile="modified radio-related text"))+"\n")
 regdb_compare={"modified_available":bool(x["regulatory_db"] and x["regulatory_db"].get("available")),"official_available":bool(y["regulatory_db"] and y["regulatory_db"].get("available"))}
 regdb_rows=["Country\\tStatus\\tStartMHz\\tEndMHz\\tMaxBandwidthMHz\\tModifiedEIRPdBm\\tOfficialEIRPdBm\\tModifiedGainDbi\\tOfficialGainDbi\\tFlags"]
 if regdb_compare["modified_available"] and regdb_compare["official_available"]:
  rcx=x["regulatory_db"]["countries"]; rcy=y["regulatory_db"]["countries"]
  changed_countries=[]; higher=lower=only_mod=only_off=0
  for country in sorted(set(rcx)|set(rcy)):
   mx=rcx.get(country); oy=rcy.get(country)
   if not mx or not oy:
    changed_countries.append(country)
    regdb_rows.append(f"{country}\\t"+("ONLY_MODIFIED_COUNTRY" if mx else "ONLY_OFFICIAL_COUNTRY")+"\\t\\t\\t\\t\\t\\t\\t\\t")
    continue
   if mx["dfs_region"]!=oy["dfs_region"]: changed_countries.append(country)
   def rule_map(c):
    return {(z["start_khz"],z["end_khz"],z["max_bw_khz"],z["flags"]):(z["max_eirp_cdbm"],z["max_antenna_gain_cdbi"]) for z in c["rules"]}
   rm,ro=rule_map(mx),rule_map(oy)
   country_changed=mx["dfs_region"]!=oy["dfs_region"] or rm!=ro
   if country_changed and country not in changed_countries: changed_countries.append(country)
   for key in sorted(set(rm)|set(ro)):
    a=rm.get(key); b=ro.get(key)
    status="IDENTICAL"
    if a is None: status="ONLY_OFFICIAL_RULE"; only_off+=1
    elif b is None: status="ONLY_MODIFIED_RULE"; only_mod+=1
    elif a[0]>b[0]: status="MODIFIED_HIGHER_EIRP"; higher+=1
    elif a[0]<b[0]: status="MODIFIED_LOWER_EIRP"; lower+=1
    elif a[1]!=b[1]: status="ANTENNA_GAIN_DIFF"
    if status!="IDENTICAL":
     regdb_rows.append(f"{country}\\t{status}\\t{key[0]/1000:g}\\t{key[1]/1000:g}\\t{key[2]/1000:g}\\t{a[0]/100 if a else ''}\\t{b[0]/100 if b else ''}\\t{a[1]/100 if a else ''}\\t{b[1]/100 if b else ''}\\t{key[3]}")
  regdb_compare.update({"modified_version":x["regulatory_db"]["version"],"official_version":y["regulatory_db"]["version"],"modified_signature_length":x["regulatory_db"]["signature_length"],"official_signature_length":y["regulatory_db"]["signature_length"],"changed_countries":changed_countries,"modified_higher_eirp_rules":higher,"modified_lower_eirp_rules":lower,"only_modified_rules":only_mod,"only_official_rules":only_off})
 (out/"regulatory-db-differences.tsv").write_text("\\n".join(regdb_rows)+"\\n")
 (out/"regulatory-db-comparison.json").write_text(json.dumps(regdb_compare,indent=2,sort_keys=True))
 xm,ym=x["manifest"],y["manifest"]; kx,ky=set(xm),set(ym); changed=sorted(q for q in kx&ky if xm[q]["sha256"]!=ym[q]["sha256"]); ox,oy=sorted(kx-ky),sorted(ky-kx)
 (out/"rootfs-changed-files.tsv").write_text("Path\tModifiedSHA256\tOfficialSHA256\tModifiedBytes\tOfficialBytes\n"+"".join(f"{q}\t{xm[q]['sha256']}\t{ym[q]['sha256']}\t{xm[q]['size']}\t{ym[q]['size']}\n" for q in changed))
 (out/"rootfs-only-in-modified.txt").write_text("\n".join(ox)+"\n"); (out/"rootfs-only-in-official.txt").write_text("\n".join(oy)+"\n")
 px,py=dict(x["packages"]),dict(y["packages"]); rows=["Status\tPackage\tModifiedVersion\tOfficialVersion"]
 for n in sorted(set(px)|set(py)):
  if n not in py: rows.append(f"ONLY_MODIFIED\t{n}\t{px[n]}\t")
  elif n not in px: rows.append(f"ONLY_OFFICIAL\t{n}\t\t{py[n]}")
  elif px[n]!=py[n]: rows.append(f"VERSION_DIFF\t{n}\t{px[n]}\t{py[n]}")
 (out/"package-differences.tsv").write_text("\n".join(rows)+"\n")
 sm={"modified_sha256":x["sha"],"official_sha256":y["sha"],"modified_bytes":x["bytes"],"official_bytes":y["bytes"],"modified_rootfs_files":len(kx),"official_rootfs_files":len(ky),"identical_common_files":len(kx&ky)-len(changed),"changed_common_files":len(changed),"only_modified":len(ox),"only_official":len(oy),"modified_packages":len(x["packages"]),"official_packages":len(y["packages"]),"package_differences":len(rows)-1,"modified_kernel":x["kernel"],"official_kernel":y["kernel"]}
 (out/"summary.json").write_text(json.dumps(sm,indent=2))
 report=["# SIMAX1800T: modified firmware vs official OpenWrt","","Exact repository binary compared with official OpenWrt 25.12.4 SIMAX1800T sysupgrade image.","Calibration/factory contents are not published; only path, size, file type and SHA-256 metadata are recorded.","","## Image identity",f"- Modified SHA-256: {x['sha']} ({x['bytes']} bytes)",f"- Official SHA-256: {y['sha']} ({y['bytes']} bytes)","","## Root filesystem",f"- Modified files: {len(kx)}; official files: {len(ky)}",f"- Identical common files: {len(kx&ky)-len(changed)}; changed common files: {len(changed)}",f"- Only modified: {len(ox)}; only official: {len(oy)}","","## Packages",f"- Modified: {len(x['packages'])}; official: {len(y['packages'])}; differences: {len(rows)-1}","","## Kernel",f"- Modified kernel: {x['kernel']}",f"- Official kernel: {y['kernel']}","","Evidence: rootfs-changed-files.tsv, package-differences.tsv, per-image Wi-Fi/driver/firmware/regulatory inventories, redacted wireless configs, calibration metadata-only inventories, kernel strings and component hashes.","","A binary/config difference alone does not prove higher real-world coverage or lawful transmit power. RF conclusions require controlled repeatable measurements and regulatory context."]
 # Record the Wi-Fi UCI commands embedded in first-boot defaults.
 wifi_default_lines=[]
 uci_dir=base/"modified"/"rootfs"/"etc"/"uci-defaults"
 if uci_dir.is_dir():
  for p in sorted(uci_dir.iterdir()):
   if p.is_file() and p.name != "99-vikoomlink-dumb-ap":
    for no,line in enumerate(p.read_text(errors="replace").splitlines(),1):
     if "wireless." in line or "txpower" in line:
      wifi_default_lines.append(f"{p.name}:{no}: {line.strip()}")
 (out/"wireless-default-settings.txt").write_text("\n".join(wifi_default_lines)+"\n")
 report += ["","## Embedded device-tree comparison",f"- DTBs extracted: modified={x["device_tree"]["count"]}, official={y["device_tree"]["count"]}",f"- Matched DTB comparisons: {len(dt_compare["matches"])}; details in device-tree-comparison.json and generated DTS diffs.","","## Radio source text scan",f"- Modified text matches: {len(radio_m)}; official text matches: {len(radio_o)}","- Full matches and unified differences are in radio-source-search.txt and radio-source-search-diff.txt; the excluded script is omitted.","","## Regulatory database comparison",f"- Regulatory database analysis: {regdb_compare}","- Country-specific EIRP, antenna-gain and frequency-rule differences are in regulatory-db-differences.tsv.","","## Kernel configuration comparison",f"- Embedded kernel configuration available: modified={x['kernel_config']['available']}, official={y['kernel_config']['available']}",f"- Configuration comparison: {config_compare}","- If present, the complete embedded configs and focused Wi-Fi option differences are included in the artifact.","","## Kernel module ELF comparison",f"- Modules compared: {sum(1 for z in elf_compare.values() if z['present_modified'] and z['present_official'])}",f"- Modules with identical imported kernel-symbol sets: {sum(1 for z in elf_compare.values() if z.get('imports_identical') is True)}",f"- Modules with identical .text sections: {sum(1 for z in elf_compare.values() if z.get('.text_identical') is True)}","- Per-section byte hashes and imported-symbol differences are included, separating code from symbol-table/metadata changes.","","## Wi-Fi-specific binary evidence"]
 for q in ["lib/firmware/mediatek/mt7915_rom_patch.bin","lib/firmware/mediatek/mt7915_wa.bin","lib/firmware/mediatek/mt7915_wm.bin","lib/firmware/regulatory.db"]:
  if q in xm and q in ym:
   report.append(f"- {q}: SHA-256 "+("identical" if xm[q]["sha256"]==ym[q]["sha256"] else "DIFFERENT"))
 build_prov={"modified":{},"official":{}}
 for label,data in [("modified",x),("official",y)]:
  pkg=dict(data["packages"])
  build_prov[label]["kernel_package_version"]=pkg.get("kernel")
  build_prov[label]["mt76_package_versions"]={k:v for k,v in pkg.items() if k.startswith(("kmod-cfg80211","kmod-mac80211","kmod-mt76","kmod-mt7915"))}
  for rel in ["lib/modules/6.12.87/mt7915e.ko","lib/modules/6.12.87/mt76.ko","lib/modules/6.12.87/mt76-connac-lib.ko","lib/modules/6.12.87/mac80211.ko","lib/modules/6.12.87/cfg80211.ko"]:
   ent=data["elf"].get(rel,{})
   build_prov[label][rel]={"comment_sha256":ent.get("comment_sha256"),"text":ent.get("section_data",{}).get(".text")}
 (out/"radio-build-provenance.json").write_text(json.dumps(build_prov,indent=2,sort_keys=True))
 report += ["","## Power-path function comparison",f"- Functions compared: {sum(1 for v in function_compare.values() if v.get('available'))}; detailed offsets and instruction similarity in radio-power-function-comparison.json.","","## Radio build provenance",f"- Kernel package version: modified={build_prov['modified']['kernel_package_version']}; official={build_prov['official']['kernel_package_version']}","- Wi-Fi module compiler comment sections and disassemblies are in each image's ELF evidence and disassembly/ folders.","- Targeted module .text section sizes and hashes are in radio-build-provenance.json.",""]
 report += ["","Driver module metadata is in modified/kernel-module-metadata.json and official/kernel-module-metadata.json. First-boot wireless UCI commands are in wireless-default-settings.txt."]
 (out/"REPORT.md").write_text("\n".join(report)+"\n")
 shutil.rmtree(base,ignore_errors=True); print((out/"REPORT.md").read_text())
if __name__=="__main__": main()

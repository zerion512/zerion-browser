use crate::crypto::ram_vault::SealedRamBlob;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::time::Instant;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub const PENDING_CREDENTIAL_TTL_SECS: u64 = 90;

#[derive(Debug, Clone)]
pub struct CaptureChannel {
    pub key: [u8; 32],
    pub marker: String,
    pub auth_token: String,
}

impl CaptureChannel {
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        let mut m_bytes = [0u8; 6];
        let mut a_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut key);
        OsRng.fill_bytes(&mut m_bytes);
        OsRng.fill_bytes(&mut a_bytes);
        Self { key, marker: format!("\u{2063}ZRN{}:", hex::encode(m_bytes)), auth_token: hex::encode(a_bytes) }
    }
}

impl Drop for CaptureChannel {
    fn drop(&mut self) {
        self.key.zeroize();
        self.marker.zeroize();
        self.auth_token.zeroize();
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingCredentialMeta {
    pub id: String,
    pub site: String,
    pub url: String,
    pub host: String,
    pub username: String,
    pub is_update: bool,
    pub existing_id: Option<String>,
    pub vault_unlocked: bool,
    pub vault_exists: bool,
    pub created_at: u64,
}

pub struct SealedPendingCredential {
    pub meta: PendingCredentialMeta,
    pub sealed_password: SealedRamBlob,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Zeroize)]
#[zeroize(drop)]
pub struct CapturedForm {
    pub url: String,
    pub host: String,
    pub site: String,
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
struct WireCapturePayload {
    a: String,
    u: String,
    p: String,
    l: String,
}

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]); s[d] ^= s[a]; s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]); s[b] ^= s[c]; s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]]);
    }
    state[12] = counter;
    state[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    state[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    state[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut work = state;
    for _ in 0..10 {
        quarter_round(&mut work, 0, 4, 8, 12);
        quarter_round(&mut work, 1, 5, 9, 13);
        quarter_round(&mut work, 2, 6, 10, 14);
        quarter_round(&mut work, 3, 7, 11, 15);
        quarter_round(&mut work, 0, 5, 10, 15);
        quarter_round(&mut work, 1, 6, 11, 12);
        quarter_round(&mut work, 2, 7, 8, 13);
        quarter_round(&mut work, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = work[i].wrapping_add(state[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&v);
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], mut counter: u32, data: &mut [u8]) {
    for chunk in data.chunks_mut(64) {
        let mut ks = chacha20_block(key, counter, nonce);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) { *b ^= *k; }
        ks.zeroize();
        counter = counter.wrapping_add(1);
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) { diff |= x ^ y; }
    diff == 0
}

pub fn try_decode_title_capture(channel: &CaptureChannel, raw_title: &str) -> Option<CapturedForm> {
    if !raw_title.starts_with(&channel.marker) { return None; }
    let b64_part = &raw_title[channel.marker.len()..];
    if b64_part.len() < 20 || b64_part.len() > 16384 { return None; }
    let raw = Zeroizing::new(B64.decode(b64_part).ok()?);
    if raw.len() < 16 { return None; }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&raw[..12]);
    let mut pt = Zeroizing::new(raw[12..].to_vec());
    chacha20_xor(&channel.key, &nonce, 1, &mut pt);
    nonce.zeroize();

    let wire: WireCapturePayload = serde_json::from_slice(&pt).ok()?;
    if !ct_eq(wire.a.as_bytes(), channel.auth_token.as_bytes()) { return None; }
    if wire.p.is_empty() || wire.p.len() > 2048 { return None; }
    let parsed = Url::parse(wire.l.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") { return None; }
    let host = parsed.host_str()?.trim().to_ascii_lowercase();
    if host.is_empty() { return None; }
    let site = host.trim_start_matches("www.").to_string();
    Some(CapturedForm { url: parsed.to_string(), host, site, username: wire.u.trim().chars().take(256).collect(), password: wire.p })
}

pub fn registrable_domain(host: &str) -> String {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() { return String::new(); }
    if clean == "localhost" || clean.parse::<std::net::IpAddr>().is_ok() { return clean; }
    let parts: Vec<&str> = clean.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 2 { return clean; }
    let tail2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    let multi_tld = matches!(
        tail2.as_str(),
        "co.uk" | "org.uk" | "ac.uk" | "gov.uk" | "com.au" | "net.au" | "org.au"
            | "co.jp" | "ne.jp" | "or.jp" | "com.br" | "com.tr" | "co.nz" | "com.mx"
            | "co.kr" | "com.sg" | "com.cn" | "co.in" | "co.za"
    );
    if multi_tld && parts.len() >= 3 {
        format!("{}.{}.{}", parts[parts.len() - 3], parts[parts.len() - 2], parts[parts.len() - 1])
    } else {
        tail2
    }
}

pub fn extract_host_from_cred(url_str: &str, site_str: &str) -> String {
    let try_parse = |raw: &str| -> Option<String> {
        let t = raw.trim();
        if t.is_empty() { return None; }
        let u = Url::parse(t).or_else(|_| {
            if !t.contains("://") && !t.contains(' ') { Url::parse(&format!("https://{}", t)) } else { Err(url::ParseError::EmptyHost) }
        }).ok()?;
        u.host_str().map(|h| h.trim().to_ascii_lowercase())
    };
    try_parse(url_str).or_else(|| try_parse(site_str)).unwrap_or_default()
}

pub fn domain_matches(cred_url: &str, cred_site: &str, active_host: &str) -> bool {
    let ah = active_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if ah.is_empty() { return false; }
    let ch = extract_host_from_cred(cred_url, cred_site);
    if ch.is_empty() { return false; }
    if ah == ch { return true; }
    let ar = registrable_domain(&ah);
    let cr = registrable_domain(&ch);
    !ar.is_empty() && ar == cr
}

pub fn build_capture_preload_js(channel: &CaptureChannel) -> String {
    let key_b64 = B64.encode(channel.key);
    let marker_json = serde_json::to_string(&channel.marker).unwrap_or_else(|_| "\"\"".to_string());
    let auth_json = serde_json::to_string(&channel.auth_token).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"(function(){{'use strict';
const zKeyB64="{key_b64}";
const zMarker={marker_json};
const zAuth={auth_json};
const zKeyBytes=(function(){{const b=atob(zKeyB64);const a=new Uint8Array(32);for(let i=0;i<32;i++)a[i]=b.charCodeAt(i);return a;}})();
const zKeyWords=new Uint32Array(8);
for(let i=0;i<8;i++)zKeyWords[i]=(zKeyBytes[i*4]|(zKeyBytes[i*4+1]<<8)|(zKeyBytes[i*4+2]<<16)|(zKeyBytes[i*4+3]<<24))>>>0;
const zRot=(v,n)=>((v<<n)|(v>>>(32-n)))>>>0;
const zQR=(s,a,b,c,d)=>{{
  s[a]=(s[a]+s[b])>>>0;s[d]=zRot(s[d]^s[a],16);
  s[c]=(s[c]+s[d])>>>0;s[b]=zRot(s[b]^s[c],12);
  s[a]=(s[a]+s[b])>>>0;s[d]=zRot(s[d]^s[a],8);
  s[c]=(s[c]+s[d])>>>0;s[b]=zRot(s[b]^s[c],7);
}};
const zBlock=(nonce,cnt)=>{{
  const st=new Uint32Array(16);
  st[0]=0x61707865;st[1]=0x3320646e;st[2]=0x79622d32;st[3]=0x6b206574;
  for(let i=0;i<8;i++)st[4+i]=zKeyWords[i];
  st[12]=cnt>>>0;
  st[13]=(nonce[0]|(nonce[1]<<8)|(nonce[2]<<16)|(nonce[3]<<24))>>>0;
  st[14]=(nonce[4]|(nonce[5]<<8)|(nonce[6]<<16)|(nonce[7]<<24))>>>0;
  st[15]=(nonce[8]|(nonce[9]<<8)|(nonce[10]<<16)|(nonce[11]<<24))>>>0;
  const w=new Uint32Array(st);
  for(let r=0;r<10;r++){{
    zQR(w,0,4,8,12);zQR(w,1,5,9,13);zQR(w,2,6,10,14);zQR(w,3,7,11,15);
    zQR(w,0,5,10,15);zQR(w,1,6,11,12);zQR(w,2,7,8,13);zQR(w,3,4,9,14);
  }}
  const out=new Uint8Array(64);
  for(let i=0;i<16;i++){{
    const v=(w[i]+st[i])>>>0;
    out[i*4]=v&255;out[i*4+1]=(v>>>8)&255;out[i*4+2]=(v>>>16)&255;out[i*4+3]=(v>>>24)&255;
  }}
  return out;
}};
const zSeal=(plainStr)=>{{
  const pt=new TextEncoder().encode(plainStr);
  const nonce=new Uint8Array(12);
  crypto.getRandomValues(nonce);
  const out=new Uint8Array(12+pt.length);
  out.set(nonce,0);
  let cnt=1;
  for(let off=0;off<pt.length;off+=64){{
    const ks=zBlock(nonce,cnt++);
    const end=Math.min(64,pt.length-off);
    for(let i=0;i<end;i++)out[12+off+i]=pt[off+i]^ks[i];
  }}
  let bin='';
  for(let i=0;i<out.length;i++)bin+=String.fromCharCode(out[i]);
  return btoa(bin);
}};
const zIsVis=(el)=>{{
  if(!el||el.disabled||el.readOnly)return false;
  if(el.offsetWidth<=0||el.offsetHeight<=0)return false;
  const cs=getComputedStyle(el);
  return cs.visibility!=='hidden'&&cs.display!=='none'&&cs.opacity!=='0';
}};
const zFindUser=(scope,pwEl)=>{{
  const root=scope||document;
  const list=Array.from(root.querySelectorAll('input'));
  let best=null;
  let bestScore=-1;
  for(const inp of list){{
    if(inp===pwEl||!zIsVis(inp))continue;
    const tp=(inp.type||'text').toLowerCase();
    if(!['text','email','tel','username',''].includes(tp))continue;
    const v=(inp.value||'').trim();
    if(!v||v.length>256)continue;
    const hint=((inp.name||'')+' '+(inp.id||'')+' '+(inp.autocomplete||'')+' '+(inp.placeholder||'')).toLowerCase();
    if(/search|query|captcha|otp|totp|2fa|code|pin|phone_code|zip|postal/.test(hint))continue;
    let sc=1;
    if(tp==='email'||/email|e-mail/.test(hint))sc=10;
    else if(/user|login|account|nick|handle|ident/.test(hint))sc=8;
    else if(v.includes('@'))sc=9;
    if(sc>bestScore){{bestScore=sc;best=v;}}
  }}
  return best||'';
}};
let lastSig='';
let lastPw='';
let lastUser='';
let dirty=false;
const zEmit=(u,p)=>{{
  if(!p||p.length<1||p.length>2048)return;
  if(!/^https?:$/i.test(location.protocol))return;
  const sig=location.origin+'|'+u+'|'+p.length+'|'+p.charCodeAt(0)+'|'+p.charCodeAt(p.length-1);
  if(sig===lastSig)return;
  lastSig=sig;
  dirty=false;
  try{{
    const frame=zMarker+zSeal(JSON.stringify({{a:zAuth,u:u||'',p:p,l:location.href}}));
    const prev=document.title||'';
    document.title=frame;
    setTimeout(function(){{try{{if(document.title===frame)document.title=prev;}}catch(_){{}}}},45);
  }}catch(_){{}}
}};
const zCaptureScope=(scope)=>{{
  const root=scope||document;
  const pws=Array.from(root.querySelectorAll('input[type="password"]')).filter(el=>el.value&&el.value.length>=1);
  if(pws.length===0){{
    if(dirty&&lastPw)zEmit(lastUser,lastPw);
    return;
  }}
  const target=pws[0];
  const u=zFindUser(scope||target.form||document,target)||lastUser;
  zEmit(u,target.value);
}};
document.addEventListener('input',function(ev){{
  const t=ev.target;
  if(!t||t.tagName!=='INPUT')return;
  const tp=(t.type||'').toLowerCase();
  if(tp==='password'){{
    if(t.value&&t.value.length>=1){{
      lastPw=t.value;
      dirty=true;
      const u=zFindUser(t.form||document,t);
      if(u)lastUser=u;
    }}
  }}else if(['text','email','tel'].includes(tp)){{
    const v=(t.value||'').trim();
    if(v&&v.length<=256){{
      const hint=((t.name||'')+' '+(t.id||'')+' '+(t.autocomplete||'')).toLowerCase();
      if(tp==='email'||v.includes('@')||/user|login|email|account|ident/.test(hint))lastUser=v;
    }}
  }}
}},true);
document.addEventListener('submit',function(ev){{zCaptureScope(ev.target&&ev.target.querySelectorAll?ev.target:document);}},true);
document.addEventListener('click',function(ev){{
  const btn=ev.target&&ev.target.closest?ev.target.closest('button,input[type="submit"],[role="button"]'):null;
  if(!btn)return;
  const form=btn.form||(btn.closest?btn.closest('form'):null);
  const scope=form||document;
  const hasPw=scope.querySelector&&scope.querySelector('input[type="password"]');
  if(hasPw&&(dirty||hasPw.value))zCaptureScope(scope);
}},true);
document.addEventListener('keydown',function(ev){{
  if(ev.key!=='Enter')return;
  const t=ev.target;
  if(t&&t.tagName==='INPUT'&&(t.type||'').toLowerCase()==='password'&&t.value)zCaptureScope(t.form||document);
}},true);
window.addEventListener('pagehide',function(){{if(dirty&&lastPw)zEmit(lastUser,lastPw);}},true);
}})();"#
    )
}

pub fn build_safe_autofill_js(username: &str, password: &str, fill_all_passwords: bool) -> String {
    let u_json = serde_json::to_string(username).unwrap_or_else(|_| "\"\"".to_string());
    let p_json = serde_json::to_string(password).unwrap_or_else(|_| "\"\"".to_string());
    let fill_all = if fill_all_passwords { "true" } else { "false" };
    format!(
        r#"(function(){{'use strict';
let u={u_json};
let p={p_json};
const fillAll={fill_all};
const setter=Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,'value')?.set;
const setVal=(el,val)=>{{
  if(!el)return;
  el.focus();
  if(setter)setter.call(el,val);
  else el.value=val;
  el.dispatchEvent(new Event('input',{{bubbles:true,composed:true}}));
  el.dispatchEvent(new Event('change',{{bubbles:true,composed:true}}));
}};
const isVis=(el)=>{{
  if(!el||el.disabled||el.readOnly)return false;
  const r=el.getBoundingClientRect();
  if(r.width<16||r.height<12)return false;
  const cs=getComputedStyle(el);
  return cs.visibility!=='hidden'&&cs.display!=='none'&&parseFloat(cs.opacity||'1')>0.05;
}};
const allInputs=Array.from(document.querySelectorAll('input')).filter(isVis);
const pwFields=allInputs.filter(el=>(el.type||'').toLowerCase()==='password');
if(p&&pwFields.length>0){{
  if(fillAll){{for(const pf of pwFields)setVal(pf,p);}}
  else{{setVal(pwFields[0],p);}}
}}
if(u){{
  const scope=(pwFields[0]&&pwFields[0].form)?Array.from(pwFields[0].form.querySelectorAll('input')).filter(isVis):allInputs;
  let targetUser=null;
  let best=-1;
  for(const inp of scope){{
    const tp=(inp.type||'text').toLowerCase();
    if(!['text','email','tel','username',''].includes(tp))continue;
    const hint=((inp.name||'')+' '+(inp.id||'')+' '+(inp.autocomplete||'')+' '+(inp.placeholder||'')).toLowerCase();
    if(/search|query|captcha|otp|totp|2fa|code/.test(hint))continue;
    let sc=1;
    if(tp==='email'||/email|e-mail/.test(hint))sc=10;
    else if(/user|login|account|ident|nick/.test(hint))sc=9;
    if(sc>best){{best=sc;targetUser=inp;}}
  }}
  if(targetUser)setVal(targetUser,u);
}}
u='';
p='';
}})();"#
    )
}

pub fn build_safe_totp_fill_js(code: &str) -> String {
    let c_json = serde_json::to_string(code).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        r#"(function(){{'use strict';
let c={c_json};
const setter=Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype,'value')?.set;
const setVal=(el,val)=>{{
  el.focus();
  if(setter)setter.call(el,val);
  else el.value=val;
  el.dispatchEvent(new Event('input',{{bubbles:true,composed:true}}));
  el.dispatchEvent(new Event('change',{{bubbles:true,composed:true}}));
}};
const isVis=(el)=>{{
  if(!el||el.disabled||el.readOnly)return false;
  const r=el.getBoundingClientRect();
  if(r.width<10||r.height<10)return false;
  const cs=getComputedStyle(el);
  return cs.visibility!=='hidden'&&cs.display!=='none';
}};
const inputs=Array.from(document.querySelectorAll('input')).filter(isVis);
const singleBoxes=inputs.filter(el=>el.maxLength===1&&['text','tel','number',''].includes((el.type||'text').toLowerCase()));
if(singleBoxes.length>=6&&c.length===6){{
  for(let i=0;i<6;i++)setVal(singleBoxes[i],c[i]);
  c='';
  return;
}}
let best=null;
let bestScore=-1;
for(const inp of inputs){{
  const tp=(inp.type||'text').toLowerCase();
  if(!['text','tel','number',''].includes(tp))continue;
  const hint=((inp.autocomplete||'')+' '+(inp.name||'')+' '+(inp.id||'')+' '+(inp.placeholder||'')).toLowerCase();
  let sc=0;
  if((inp.autocomplete||'').toLowerCase()==='one-time-code')sc=20;
  else if(/otp|totp|2fa|mfa|verify|authcode|passcode|token|code/.test(hint))sc=12;
  else if(inp.inputMode==='numeric'||tp==='tel'||tp==='number')sc=5;
  if(sc>bestScore){{bestScore=sc;best=inp;}}
}}
if(best)setVal(best,c);
c='';
}})();"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chacha20_roundtrip_and_title_decode() {
        let ch = CaptureChannel::generate();
        let payload = serde_json::json!({
            "a": ch.auth_token,
            "u": "alice@example.com",
            "p": "Sup3r!Secret#2026",
            "l": "https://github.com/login"
        }).to_string();
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let mut ct = payload.as_bytes().to_vec();
        chacha20_xor(&ch.key, &nonce, 1, &mut ct);
        let mut blob = Vec::with_capacity(12 + ct.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        let title = format!("{}{}", ch.marker, B64.encode(&blob));

        let decoded = try_decode_title_capture(&ch, &title).expect("valid decode");
        assert_eq!(decoded.host, "github.com");
        assert_eq!(decoded.username, "alice@example.com");
        assert_eq!(decoded.password, "Sup3r!Secret#2026");
        assert!(try_decode_title_capture(&ch, "GitHub - Login").is_none());
    }

    #[test]
    fn domain_matching_blocks_lookalikes() {
        assert!(domain_matches("https://github.com/login", "GitHub", "github.com"));
        assert!(domain_matches("https://accounts.google.com", "Google", "mail.google.com"));
        assert!(domain_matches("https://bbc.co.uk/signin", "BBC", "account.bbc.co.uk"));
        assert!(!domain_matches("https://github.com/login", "GitHub", "evil-github.com"));
        assert!(!domain_matches("https://github.com/login", "GitHub", "github.com.evil.net"));
    }
}

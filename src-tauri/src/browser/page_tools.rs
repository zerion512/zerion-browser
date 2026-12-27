pub const MONO_DARK_TOGGLE_JS: &str = r#"(function(){
  const id='zerion-mono-invert';
  const existing=document.getElementById(id);
  if(existing){existing.remove();return;}
  const st=document.createElement('style');
  st.id=id;
  st.textContent='html{filter:invert(0.92) grayscale(1) contrast(1.06)!important;background:#050505!important;}img,video,picture,canvas{filter:invert(1) grayscale(0.4)!important;}';
  (document.head||document.documentElement).appendChild(st);
})();"#;

pub const SITE_STORAGE_WIPE_JS: &str = r#"(function(){
  try{localStorage.clear();}catch(_){}
  try{sessionStorage.clear();}catch(_){}
  try{
    document.cookie.split(';').forEach(function(c){
      const eq=c.indexOf('=');
      const name=(eq>-1?c.substr(0,eq):c).trim();
      if(name){document.cookie=name+'=;expires=Thu, 01 Jan 1970 00:00:00 GMT;path=/';}
    });
  }catch(_){}
})();"#;

pub const MUTE_TOGGLE_JS: &str = r#"(function(){
  window.__zerionMuted = !window.__zerionMuted;
  const muted = Boolean(window.__zerionMuted);
  document.querySelectorAll('audio,video').forEach(function(m){
    try { m.muted = muted; } catch(_) {}
  });
})();"#;

pub const PIP_TOGGLE_JS: &str = r#"(function(){
  try {
    if (document.pictureInPictureElement) {
      document.exitPictureInPicture();
      return;
    }
    const vids = Array.from(document.querySelectorAll('video')).filter(function(v){
      return v.readyState > 0 && !v.disablePictureInPicture;
    });
    if (vids.length > 0 && vids[0].requestPictureInPicture) {
      vids[0].requestPictureInPicture();
    }
  } catch(_) {}
})();"#;

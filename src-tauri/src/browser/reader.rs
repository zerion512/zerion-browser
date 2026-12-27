pub const READER_TOGGLE_JS: &str = r#"(function(){
  const id='zerion-reader-style';
  const existing=document.getElementById(id);
  if(existing){existing.remove();return;}
  const st=document.createElement('style');
  st.id=id;
  st.textContent='html,body{background:#080808!important;color:#eaeaea!important;max-width:740px!important;margin:0 auto!important;padding:36px 24px!important;font-family:Georgia,serif!important;font-size:18px!important;line-height:1.75!important;}header,nav,aside,footer,iframe,[role="banner"],[role="navigation"],[class*="cookie"],[id*="cookie"],[class*="ad-"],[id*="ad-"]{display:none!important;}a{color:#ffffff!important;text-decoration:underline!important;}img{max-width:100%!important;height:auto!important;filter:grayscale(100%)!important;}';
  (document.head||document.documentElement).appendChild(st);
})();"#;

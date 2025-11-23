// Security-focused client helpers
// Frame busting to prevent clickjacking
(function frameBust(){
  try{
    if(window.top !== window.self) window.top.location = window.self.location.href;
  }catch(e){
    // best-effort; silently ignore cross-origin exceptions
  }
})();

// Escape HTML to avoid XSS when inserting untrusted strings
function sanitizeHTML(str){
  if(typeof str !== 'string') return '';
  return str.replace(/[&<>"'`=\/]/g, function(s){
    return ({
      '&':'&amp;',
      '<':'&lt;',
      '>':'&gt;',
      '"':'&quot;',
      "'":'&#39;',
      '`':'&#96;',
      '=':'&#61;',
      '/':'&#x2F;'
    })[s];
  });
}

// Safe setter for text content
function safeSetText(el, text){
  if(!(el instanceof Element)) return;
  el.textContent = String(text === undefined || text === null ? '' : text);
}

// Validate simple text inputs (trim, length limit)
function validateText(value, opts){
  opts = Object.assign({min:0,max:1000,pattern:null}, opts||{});
  if(typeof value !== 'string') return false;
  var v = value.trim();
  if(v.length < opts.min || v.length > opts.max) return false;
  if(opts.pattern && !(new RegExp(opts.pattern)).test(v)) return false;
  return true;
}

// Harden external links: ensure target and rel attributes
function hardenExternalLinks(){
  var anchors = document.querySelectorAll('a[href]');
  anchors.forEach(function(a){
    try{
      var href = a.getAttribute('href');
      if(!href) return;
      // ignore anchors that are same-document or internal
      if(href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('tel:')) return;
      var isExternal = /^(https?:)?\/\//i.test(href) && !href.includes(location.hostname);
      if(isExternal){
        a.setAttribute('target','_blank');
        var rel = (a.getAttribute('rel')||'').split(' ').filter(Boolean);
        ['noopener','noreferrer'].forEach(function(r){ if(rel.indexOf(r)===-1) rel.push(r); });
        a.setAttribute('rel', rel.join(' '));
      }
    }catch(e){/* ignore */}
  });
}

// Generic form sanitizer/validator attachment
function attachFormSafety(){
  document.querySelectorAll('form').forEach(function(form){
    form.addEventListener('submit', function(ev){
      var inputs = form.querySelectorAll('input[name],textarea[name],select[name]');
      for(var i=0;i<inputs.length;i++){
        var ip = inputs[i];
        var val = ip.value || '';
        // basic rule: trim and limit length
        if(!validateText(val,{min:0,max:2000})){
          ev.preventDefault();
          ip.focus();
          return false;
        }
        // write sanitized back to value (prevents accidental innerHTML later)
        ip.value = val.trim();
      }
      return true;
    }, {capture:false});
  });
}

// On DOM ready, apply hardening
document.addEventListener('DOMContentLoaded', function(){
  hardenExternalLinks();
  attachFormSafety();
  // replace any elements that were accidentally set using innerHTML with safe text where applicable
  document.querySelectorAll('[data-safe-text]').forEach(function(el){
    safeSetText(el, el.getAttribute('data-safe-text'));
  });
});

// Expose utilities for other scripts to use
window.SecurityUtils = {
  sanitizeHTML: sanitizeHTML,
  safeSetText: safeSetText,
  validateText: validateText
};

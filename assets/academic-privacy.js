'use strict';
(function(){
  function fallback(img){
    img.hidden=true;
    const mode=img.dataset.imageFallback;
    const next=mode==='parent-next'?img.parentElement?.nextElementSibling:mode==='next'?img.nextElementSibling:null;
    if(next)next.style.display='flex';
    if(mode==='figure'&&img.closest('figure'))img.closest('figure').hidden=true;
  }
  document.addEventListener('error',e=>{if(e.target instanceof HTMLImageElement)fallback(e.target)},true);
  for(const im of document.querySelectorAll('img[src]'))if(im.complete&&!im.naturalWidth)fallback(im);
})();

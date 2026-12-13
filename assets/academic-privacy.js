'use strict';
(function(){
  function fallback(img){
    const replacement=img.dataset.fallbackSrc;
    if(replacement&&img.getAttribute('src')!==replacement){
      img.alt=img.dataset.fallbackAlt||img.alt;
      img.src=replacement;
      img.hidden=false;
      const figure=img.closest('figure');
      if(figure){const caption=figure.querySelector('figcaption');if(caption)caption.textContent='Ficha gráfica · Academic portfolio';}
      return;
    }
    img.hidden=true;
    const mode=img.dataset.imageFallback;
    const next=mode==='parent-next'?img.parentElement?.nextElementSibling:mode==='next'?img.nextElementSibling:null;
    if(next)next.style.display='flex';
    if(mode==='figure'&&img.closest('figure'))img.closest('figure').hidden=true;
  }
  document.addEventListener('error',e=>{if(e.target instanceof HTMLImageElement)fallback(e.target)},true);
  for(const im of document.querySelectorAll('img[src]'))if(im.complete&&!im.naturalWidth)fallback(im);
})();

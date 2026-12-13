'use strict';
(function(){
  const imgs=[...document.querySelectorAll('img[data-external-src]')];
  const es=document.documentElement.lang.startsWith('es');
  const controls=new Map();
  function fallback(img){
    img.hidden=true;
    const mode=img.dataset.imageFallback;
    const next=mode==='parent-next'?img.parentElement?.nextElementSibling:img.nextElementSibling;
    if((mode==='next'||mode==='parent-next')&&next&&!next.classList.contains('media-image-button'))next.style.display='flex';
    const button=controls.get(img);
    if(button){button.hidden=false;button.disabled=false;button.textContent=es?'Ver imagen':'View image';}
  }
  function loaded(img){
    img.hidden=false;
    const button=controls.get(img);
    if(button)button.hidden=true;
    const mode=img.dataset.imageFallback;
    const next=mode==='parent-next'?img.parentElement?.nextElementSibling:img.nextElementSibling;
    if((mode==='next'||mode==='parent-next')&&next&&!next.classList.contains('media-image-button'))next.style.display='none';
  }
  document.addEventListener('error',e=>{if(e.target instanceof HTMLImageElement)fallback(e.target)},true);
  document.addEventListener('load',e=>{if(e.target instanceof HTMLImageElement&&e.target.dataset.externalSrc)loaded(e.target)},true);
  for(const im of document.querySelectorAll('img[src]'))if(im.complete&&!im.naturalWidth)fallback(im);
  for(const im of imgs){
    if(im.classList.contains('archive-preview-thumb'))continue;
    const button=document.createElement('button');
    button.type='button';button.className='media-image-button';
    button.textContent=es?'Ver imagen':'View image';
    const anchor=im.closest('a');
    const host=anchor||im;
    host.insertAdjacentElement('afterend',button);
    controls.set(im,button);
    button.addEventListener('click',e=>{
      e.preventDefault();e.stopPropagation();
      button.disabled=true;im.referrerPolicy='no-referrer';im.hidden=false;im.src=im.dataset.externalSrc;
      const details=im.closest('details');
      if(details){const thumb=details.querySelector('img.archive-preview-thumb');if(thumb){thumb.referrerPolicy='no-referrer';thumb.hidden=false;thumb.src=thumb.dataset.externalSrc;}}
      if(im.complete&&im.naturalWidth)loaded(im);
    });
  }
})();

'use strict';
(function(){
  const imgs=[...document.querySelectorAll('img[data-external-src]')];
  function fallback(img){
    img.hidden=true;
    const mode=img.dataset.imageFallback;
    const next=mode==='parent-next'?img.parentElement?.nextElementSibling:img.nextElementSibling;
    if((mode==='next'||mode==='parent-next')&&next)next.style.display='flex';
    if(mode==='figure'&&img.closest('figure'))img.closest('figure').hidden=true;
  }
  function loaded(img){
    img.hidden=false;
    const mode=img.dataset.imageFallback;
    const next=mode==='parent-next'?img.parentElement?.nextElementSibling:img.nextElementSibling;
    if((mode==='next'||mode==='parent-next')&&next)next.style.display='none';
  }
  document.addEventListener('error',e=>{if(e.target instanceof HTMLImageElement)fallback(e.target)},true);
  document.addEventListener('load',e=>{if(e.target instanceof HTMLImageElement&&e.target.dataset.externalSrc)loaded(e.target)},true);
  for(const im of document.querySelectorAll('img[src]'))if(im.complete&&!im.naturalWidth)fallback(im);
  if(!imgs.length)return;
  const es=document.documentElement.lang.startsWith('es');
  const panel=document.createElement('aside');panel.className='external-image-control';panel.setAttribute('aria-label',es?'Privacidad de las imágenes':'Image privacy');
  const note=document.createElement('p');note.textContent=es?'Las imágenes alojadas en sitios externos no se cargan automáticamente. Al mostrarlas, esos sitios pueden recibir tu dirección IP y datos técnicos del navegador.':'Images hosted by third parties are not loaded automatically. Displaying them may disclose your IP address and technical browser data to those sites.';
  const btn=document.createElement('button');btn.type='button';btn.textContent=es?'Mostrar imágenes externas':'Show external images';
  const status=document.createElement('span');status.setAttribute('role','status');
  panel.append(note,btn,status);
  const target=document.querySelector('main')||document.body;target.prepend(panel);
  btn.addEventListener('click',()=>{for(const im of imgs){im.referrerPolicy='no-referrer';im.hidden=false;im.src=im.dataset.externalSrc;}btn.disabled=true;status.textContent=es?'Imágenes habilitadas para esta página.':'Images enabled for this page.';});
})();

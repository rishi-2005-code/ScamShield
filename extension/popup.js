const status=document.getElementById('status'), findings=document.getElementById('findings');
async function run(mode){
  findings.replaceChildren();status.textContent='Scanning…';
  try {
    const [tab]=await chrome.tabs.query({active:true,currentWindow:true});
    if(!tab||!tab.id)throw new Error('No active tab.');
    let value=tab.url||'';
    if(mode==='selected'){
      const [response]=await chrome.scripting.executeScript({target:{tabId:tab.id},func:()=>window.getSelection().toString()});
      value=response.result||'';
    }
    if(!value.trim())throw new Error('Select some text first.');
    const r=await fetch('http://127.0.0.1:8765/api/scan',{method:'POST',headers:{'Content-Type':'application/json','X-ScamShield':'1'},body:JSON.stringify({text:value.slice(0,16000)})});
    const data=await r.json();if(!r.ok)throw new Error(data.error||'Local API rejected request.');
    status.textContent=data.score+'/100 — '+data.level+'. Not a safety guarantee.';
    for(const entry of data.findings){const item=document.createElement('li');item.textContent=entry.message;findings.appendChild(item)}
    if(!data.findings.length){const item=document.createElement('li');item.textContent='No configured signals. Verify independently.';findings.appendChild(item)}
  }catch(error){status.textContent='Scan unavailable: '+error.message+'. Check local server and extension setup.'}
}
document.getElementById('selected').addEventListener('click',()=>run('selected'));
document.getElementById('url').addEventListener('click',()=>run('url'));

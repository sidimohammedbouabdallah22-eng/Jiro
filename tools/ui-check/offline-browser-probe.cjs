// Controlled browser/OS probe: no application credentials and no HTTP workload.
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const runtime='/opt/jiro-identity-browser';
const {chromium}=require(runtime+'/node_modules/playwright');
async function main(){
  const count=Number(process.argv[2]);assert(Number.isInteger(count)&&count>=1&&count<=30);
  const meta=JSON.parse(fs.readFileSync(runtime+'/node_modules/playwright-core/browsers.json'));
  const entry=meta.browsers.find(value=>value.name==='chromium-headless-shell');assert(/^\d+$/.test(entry.revision));
  const executable=path.join(runtime,'browsers','chromium_headless_shell-'+entry.revision,'chrome-headless-shell-linux64/chrome-headless-shell');
  assert(fs.realpathSync(executable).startsWith(runtime+'/browsers/'));
  const home=fs.mkdtempSync(path.join(os.tmpdir(),'owaf-offline-browser-'));
  const report={completed:0,network_attempts:0,executable_sha256:createHash('sha256').update(fs.readFileSync(executable)).digest('hex')};
  try{
    for(let index=0;index<count;index++){
      const browser=await chromium.launch({executablePath:executable,headless:true,env:{...process.env,HOME:home}});
      try{
        report.browser_version=browser.version();
        const page=await browser.newPage();
        await page.route('**/*',route=>{report.network_attempts++;return route.abort();});
        await page.setContent('<!doctype html><title>Owned offline probe</title><p id="result">local</p>');
        assert.equal(await page.locator('#result').textContent(),'local');
        assert.equal(await page.evaluate(()=>Array.from({length:10000},(_,i)=>i).reduce((a,b)=>a+b,0)),49995000);
        report.completed++;
        console.log(JSON.stringify({browser_iteration:report.completed}));
      }finally{await browser.close();}
    }
    assert.equal(report.network_attempts,0);
    console.log(JSON.stringify({browser:report}));
  }finally{fs.rmSync(home,{recursive:true,force:true});}
}
main().catch(error=>{console.error(error.name);process.exitCode=1;});

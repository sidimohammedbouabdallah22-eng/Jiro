// Owned Linux reference only. Secrets arrive on stdin; results contain no credentials.
const assert = require('node:assert/strict');
const {createHmac, createHash} = require('node:crypto');
const fs = require('node:fs');
const {chromium} = require('playwright');

function otp(secret, step, encoded = false) {
  let key = Buffer.from(secret);
  if (encoded) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const bits = [...secret].map(c => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('');
    key = Buffer.from((bits.match(/.{8}/g) || []).map(s => parseInt(s, 2)));
  }
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(step));
  const hash = createHmac('sha1', key).update(counter).digest();
  return ((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
}
async function freshStep(previous = -1) {
  while (Math.floor(Date.now()/30000) <= previous || Date.now()%30000 > 22000)
    await new Promise(resolve => setTimeout(resolve, 250));
  return Math.floor(Date.now()/30000);
}
async function api(page, path) {
  return page.evaluate(async path => {
    const response = await fetch('/api/v1/'+path, {cache:'no-store'});
    return {status:response.status, value:await response.json()};
  }, path);
}
async function identity(page, role, method, username = role==='viewer'?'qa-viewer':'qa-admin') {
  const result = await api(page, 'me'); assert.equal(result.status, 200);
  assert.equal(result.value.role, role); assert.equal(result.value.authentication_method, method);
  assert.equal(result.value.username, username);
  assert.equal(result.value.strong_authentication, true);
  const cookie = (await page.context().cookies()).find(c => c.name === 'openwaf_session');
  assert(cookie && cookie.secure && cookie.httpOnly && cookie.sameSite === 'Strict');
  return {role, method, strong:true, secure_cookie:true};
}
async function main() {
  let input=''; for await (const chunk of process.stdin) input+=chunk;
  const f=JSON.parse(input);
  assert(['source','outage','restored','restored-local','management-local'].includes(f.phase));
  assert.equal(new URL(f.origin).hostname, 'console.jiro.test');
  if (f.phase !== 'management-local') assert.equal(new URL(f.provider).hostname, 'idp.jiro.test');
  const localUsername = f.phase === 'management-local' ? f.local_username : (f.local_username || 'qa-admin');
  assert.match(localUsername, /^[a-z0-9][a-z0-9_.-]{0,63}$/);
  const oidcUsername = f.oidc_username || 'qa-viewer';
  assert.match(oidcUsername, /^[a-z0-9][a-z0-9_.-]{0,63}$/);
  const applicationIds = f.application_ids || ['qa-0'];
  assert(Array.isArray(applicationIds) && applicationIds.length > 0);
  assert(applicationIds.every(id => typeof id === 'string' && id.length > 0));
  const launch = home => chromium.launch({headless:true, executablePath:f.browser_executable, env:{...process.env,HOME:home},
    args:['--no-proxy-server','--host-resolver-rules=MAP wrong.jiro.test 127.0.0.1']});
  const result={passed:false,phase:f.phase,ignore_https_errors:false,checks:{}};
  const untrusted=await launch(f.untrusted_home);
  try {
    const page=await untrusted.newPage({ignoreHTTPSErrors:false});
    await assert.rejects(page.goto(f.origin), /ERR_CERT_AUTHORITY_INVALID/);
    result.checks.untrusted_ca_rejected=true;
  } finally {await untrusted.close();}
  const browser=await launch(process.env.HOME);
  try {
    result.browser_version=browser.version();
    result.browser_executable_sha256=createHash('sha256').update(fs.readFileSync(f.browser_executable)).digest('hex');
    const context=await browser.newContext({ignoreHTTPSErrors:false});
    const negative=await context.newPage();negative.setDefaultTimeout(30000);
    const wrong=new URL(f.origin);wrong.hostname='wrong.jiro.test';
    await assert.rejects(negative.goto(wrong.href), /ERR_CERT_COMMON_NAME_INVALID/);
    await negative.close();
    result.checks.wrong_hostname_rejected=true;
    let page=await context.newPage(); page.setDefaultTimeout(30000);
    const response=await page.goto(f.origin);assert.equal(response.status(),200);
    const security=await response.securityDetails();assert.equal(security.issuer,'Jiro lab issuer');
    result.checks.trusted_https_loaded=true;
    if (f.phase !== 'management-local') await page.locator('#oidc-signin').waitFor({state:'visible'});
    if (f.phase === 'outage' || f.phase === 'restored-local' || f.phase === 'management-local') {
      if (f.phase === 'outage') {
        // The gateway was restarted with the provider stopped: discovery must
        // fail closed at the start endpoint, before any provider navigation.
        const failed=page.waitForResponse(r=>r.url()===f.origin+'/api/v1/login/oidc' && r.request().method()==='POST');
        await page.locator('#oidc-signin').click();
        result.provider_start_status=(await failed).status();assert.equal(result.provider_start_status,503);
        await page.waitForFunction(()=>document.querySelector('#login-error').textContent.trim().length>0);
        assert.equal(new URL(page.url()).origin,f.origin);
        await page.close();page=await context.newPage();page.setDefaultTimeout(30000);
        await page.goto(f.origin);assert.equal((await api(page,'me')).status,401);
        result.checks.provider_outage_no_session=true;
      }
      await page.locator('#login-method').selectOption('account');
      await page.locator('#login-username').fill(localUsername);await page.locator('#login-password').fill(f.password);
      await page.locator('#login-form button[type=submit]').click();
      await page.waitForFunction(()=>!document.querySelector('#login-form button[type=submit]').disabled);
      const weak=await api(page,'me');
      assert(weak.status===401 || (weak.status===200 && weak.value.strong_authentication===false && weak.value.mfa_enrollment_required===true));
      result.checks.password_only_no_privileged_session=true;
      // A limited enrollment session, when issued, must be explicitly logged out.
      if (weak.status===200) {await page.locator('#logout').click();await page.locator('#login').waitFor({state:'visible'});}
      const step=await freshStep(f.previous_step);
      await page.locator('#login-method').selectOption('account');
      await page.locator('#login-username').fill(localUsername);await page.locator('#login-password').fill(f.password);
      await page.locator('#login-code').fill(otp(f.local_secret,step,true));
      await page.locator('#login-form button[type=submit]').click();
      await page.locator('#logout').waitFor({state:'visible'});
      result.identity=await identity(page,'administrator','local',localUsername);result.local_step=step;
      result.checks.local_mfa_ui_recovery=true;
    } else {
      await page.locator('#oidc-signin').click();
      await page.waitForURL(url=>url.origin===f.provider);
      assert.equal(new URL(page.url()).origin,f.provider);
      await page.locator('input[name=username]').fill('organization-user');
      await page.locator('input[name=password]').fill(f.provider_password);await page.locator('#kc-login').click();
      await page.locator('input[name=otp]').waitFor();
      assert.equal(new URL(page.url()).origin,f.provider);
      const step=await freshStep(Math.floor(Date.now()/30000));
      await page.locator('input[name=otp]').fill(otp(f.provider_secret,step));await page.locator('#kc-login').click();
      await page.waitForURL(url=>url.origin===f.origin);await page.locator('#logout').waitFor({state:'visible'});
      result.identity=await identity(page,'viewer','oidc',oidcUsername);
      assert.equal((await api(page,'accounts')).status,403);
      const config=await api(page,'config');assert.equal(config.status,200);
      assert.deepEqual(config.value.applications.map(app=>app.application_id),applicationIds);
      result.checks.sso_ui_and_scope=true;
    }
    await page.locator('#logout').click();await page.locator('#login').waitFor({state:'visible'});
    assert.equal((await api(page,'me')).status,401);result.checks.logout_revoked=true;
    result.passed=true;
  } finally {await browser.close();}
  process.stdout.write(JSON.stringify(result));
}
if (require.main===module) main().catch(error=>{
  process.stderr.write('Owned browser identity qualification failed: '+error.name+'\n'+
    String(error.message).split('\n')[0].replace(/https?:\/\/\S+/g,'[origin]')+'\n'+
    String(error.stack).split('\n').filter(line=>/^\s+at /.test(line)).join('\n')+'\n');
  process.exitCode=1;
});
module.exports={otp};

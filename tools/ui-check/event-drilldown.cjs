// Run against an isolated build: node tools/ui-check/event-drilldown.cjs <waf-server binary>
const assert = require("node:assert/strict");
const { once } = require("node:events");
const { spawn } = require("node:child_process");
const { randomBytes } = require("node:crypto");
const fs = require("node:fs/promises");
const { createServer } = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");
const { chromium } = require("playwright");

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return server.address().port;
}

async function unusedPort() {
  const server = createServer();
  const port = await listen(server);
  await new Promise((resolve, reject) =>
    server.close((error) => (error ? reject(error) : resolve())),
  );
  return port;
}

async function waitFor(check, message) {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (await check()) return;
    await delay(100);
  }
  throw new Error(message);
}

async function main(binary) {
  assert.ok(binary, "Pass the path to an isolated waf-server build");
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "jiro-event-drilldown-"));
  const backend = createServer((_req, res) => res.end("Fixture upstream"));
  let processHandle, browser;
  try {
    const upstream = await listen(backend);
    const admin = await unusedPort();
    const proxy = await unusedPort();
    const origin = `http://127.0.0.1:${admin}`;
    const config = path.join(dir, "policy.json");
    const token = randomBytes(32).toString("hex");
    await fs.writeFile(config, JSON.stringify({
      schema_version: 1,
      revision: 1,
      name: "Event drill-down fixture",
      upstream: `http://127.0.0.1:${upstream}`,
      mode: "enforcing",
      paranoia: 1,
      inbound_threshold: 5,
      outbound_threshold: 4,
      request_limit: 1048576,
      response_limit: 1048576,
      inspect_response: false,
      exclusions: [],
      custom_rules: [
        'SecRule REQUEST_URI "@streq /blocked-fixture" "id:10001,phase:1,deny,status:403,log,msg:\'Blocked fixture\'"',
        'SecRule REQUEST_URI "@streq /detected-fixture" "id:10002,phase:1,pass,log,msg:\'Detected fixture\'"',
      ].join("\n"),
    }));
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([key]) => !/^OPENWAF_/i.test(key)),
    );
    const args = ["-config", config, "-admin", `127.0.0.1:${admin}`, "-listen", `127.0.0.1:${proxy}`];
    processHandle = spawn(path.resolve(binary), args, {
      cwd: dir,
      env: { ...env, OPENWAF_ADMIN_TOKEN: token },
      stdio: ["ignore", "ignore", "inherit"],
      windowsHide: true,
    });
    await once(processHandle, "spawn");
    await waitFor(
      () => fetch(origin).then((res) => res.ok).catch(() => false),
      "Fixture server did not start",
    );
    for (const [route, count, status] of [
      ["blocked-fixture", 101, 403],
      ["detected-fixture", 1, 200],
    ]) {
      for (let i = 0; i < count; i++) {
        const res = await fetch(`http://127.0.0.1:${proxy}/${route}`);
        assert.equal(res.status, status);
        await res.text();
      }
    }
    await waitFor(async () => {
      const res = await fetch(origin + "/api/v1/events/search?limit=110", {
        headers: { Authorization: "Bearer " + token },
      });
      return res.ok && (await res.json()).items.length === 102;
    }, "Fixture events did not become durable");

    browser = await chromium.launch({
      executablePath: process.env.CHROME_PATH || (process.platform === "win32"
        ? "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" : undefined),
    });
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    const action = page.getByRole("combobox", { name: "Filter action" });
    const rows = page.locator("#all-events tr");
    const waitCount = (count) => page.getByText(`${count} loaded events`, { exact: true }).waitFor();
    await page.goto(origin);
    await page.locator("#token").fill(token);
    await page.getByRole("button", { name: "Open security console" }).click();
    const blocked = page.getByRole("link", { name: /^Blocked requests/ });
    await blocked.focus();
    await page.keyboard.press("Enter");
    await waitCount(100);
    assert.equal(await action.inputValue(), "blocked");
    assert.equal(await action.evaluate((el) => el === document.activeElement), true);
    assert.equal(await rows.filter({ hasText: "/blocked-fixture" }).count(), 100);
    await page.getByRole("button", { name: "Load older events" }).click();
    await waitCount(101);
    assert.equal(await rows.filter({ hasText: "/blocked-fixture" }).count(), 101);

    await page.reload();
    await waitCount(100);
    assert.equal(await action.inputValue(), "blocked");
    await page.getByRole("button", { name: "Clear action" }).click();
    await waitCount(100);
    assert.equal(await action.inputValue(), "");
    assert.equal(await rows.filter({ hasText: "/detected-fixture" }).count(), 1);
    assert.equal(new URL(page.url()).hash, "#events");

    await page.getByRole("button", { name: "Overview" }).click();
    await page.getByRole("link", { name: /^Detected requests/ }).click();
    await waitCount(1);
    assert.equal(await action.inputValue(), "detected");
    assert.equal(await rows.filter({ hasText: "/detected-fixture" }).count(), 1);
    const refreshed = page.waitForResponse((response) => {
      const url = new URL(response.url());
      return url.pathname === "/api/v1/events/search" && url.searchParams.get("action") === "detected";
    });
    await page.locator("#refresh").click();
    assert.equal((await refreshed).ok(), true);
    await waitCount(1);
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false);
    const downloaded = page.waitForEvent("download");
    await page.getByRole("button", { name: "Export loaded JSON" }).click();
    const exported = JSON.parse(await fs.readFile(await (await downloaded).path(), "utf8"));
    assert.deepEqual(exported.map(({ action }) => action), ["detected"]);
    assert.deepEqual(errors, []);
    console.log("PASS: event drill-down, reload, clear, pagination, mobile layout and export");
  } finally {
    await browser?.close();
    if (processHandle?.pid && processHandle.exitCode === null && !processHandle.signalCode) {
      const closed = once(processHandle, "exit");
      processHandle.kill();
      await closed;
    }
    backend.close();
    await fs.rm(dir, { recursive: true, force: true });
  }
}

main(process.argv[2]).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

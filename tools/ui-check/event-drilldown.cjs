// Run against an isolated build: node tools/ui-check/event-drilldown.cjs <waf-server binary>
const assert = require("node:assert/strict");
const { once } = require("node:events");
const { spawn } = require("node:child_process");
const { randomBytes } = require("node:crypto");
const fs = require("node:fs/promises");
const { createServer, get } = require("node:http");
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
  const backend = createServer((req, res) => {
    if (req.url.startsWith("/upstream-offline?")) return res.destroy();
    res.end("Fixture upstream");
  });
  let processHandle, browser;
  try {
    const upstream = await listen(backend);
    const admin = await unusedPort();
    const proxy = await unusedPort();
    const origin = `http://127.0.0.1:${admin}`;
    const config = path.join(dir, "policy.json");
    const token = randomBytes(32).toString("hex");
    const policy = {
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
    };
    const upstreamURL = `http://127.0.0.1:${upstream}`;
    await fs.writeFile(config, JSON.stringify({
      schema_version: 2,
      revision: 1,
      applications: [
        {
          application_id: "primary",
          name: "Event drill-down fixture",
          hosts: ["127.0.0.1", "fixture.test"],
          upstream: upstreamURL,
          policy,
        },
        {
          application_id: "rate-fixture",
          name: "Rate refusal fixture",
          hosts: ["rate.fixture.test"],
          upstream: upstreamURL,
          policy: { ...policy, mode: "disabled", custom_rules: "" },
          traffic_controls: {
            requests_per_second: 1, burst: 1,
            client_requests_per_second: 1, client_burst: 1,
          },
        },
      ],
    }));
    const fixtureRequest = (route, host) => new Promise((resolve, reject) => {
      get(`http://127.0.0.1:${proxy}${route}`, { headers: { Host: host } }, (response) => {
        response.resume().on("end", () => resolve(response)).on("error", reject);
      }).on("error", reject);
    });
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
    await rows.first().click();
    const detail = page.getByRole("dialog", { name: "Event details" });
    await detail.waitFor();
    assert.match(await detail.innerText(), /Listener destination IP\s+127\.0\.0\.1/);
    assert.match(await detail.innerText(), /200 · Upstream response/);
    assert.match(await detail.innerText(), /10002 · Detected fixture/);
    await detail.getByRole("button", { name: "Close" }).click();

    await page.getByText("More filters", { exact: true }).click();
    await page.getByLabel("Hostname", { exact: true }).fill("127.0.0.1");
    await page.getByLabel("Client IP", { exact: true }).fill("127.0.0.1");
    await page.getByLabel("Listener destination IP", { exact: true }).fill("127.0.0.1");
    await page.getByLabel("HTTP method", { exact: true }).fill("GET");
    await page.getByLabel("HTTP status", { exact: true }).fill("200");
    await page.getByLabel("Rule ID", { exact: true }).fill("10002");
    await page.getByRole("button", { name: "Apply filters" }).click();
    await waitCount(1);
    assert.match(await page.locator("#event-active-filters").innerText(), /6 applied/);
    await page.reload();
    await waitCount(1);
    assert.match(await page.locator("#event-active-filters").innerText(), /6 applied/);
    await page.locator("#event-advanced summary").click();
    await page.getByLabel("Rule ID", { exact: true }).fill("10001");
    await page.getByRole("button", { name: "Apply filters" }).click();
    await waitCount(0);
    await page.getByRole("button", { name: "Reset more filters" }).click();
    await waitCount(1);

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
    const failure = await fixtureRequest("/upstream-offline?note=private-fixture-value", "fixture.test");
    assert.equal(failure.statusCode, 502);
    await action.selectOption("error");
    await rows.filter({ hasText: "/upstream-offline" }).first().click();
    assert.match(await detail.innerText(), /502 · Jiro/);
    assert.match(await detail.innerText(), /No rule match/);
    assert.doesNotMatch(await detail.innerText(), /private-fixture-value/);
    await detail.getByRole("button", { name: "Close" }).click();
    assert.equal((await fixtureRequest("/rate-fixture", "rate.fixture.test")).statusCode, 200);
    const refusal = await fixtureRequest("/rate-fixture", "rate.fixture.test");
    assert.equal(refusal.statusCode, 429);
    assert.equal(refusal.headers["retry-after"], "1");
    await waitFor(async () => {
      const response = await fetch(origin + "/api/v1/events/search?action=rate_limited", {
        headers: { Authorization: "Bearer " + token },
      });
      return response.ok && (await response.json()).items.length === 1;
    }, "Rate refusal did not become durable");
    await action.selectOption("rate_limited");
    await rows.filter({ hasText: "/rate-fixture" }).first().click();
    assert.match(await detail.innerText(), /Rate-limit causes\s+Application request limit \+ Client request limit × 1/);
    assert.match(await detail.innerText(), /No rule match/);
    await detail.getByRole("button", { name: "Close" }).click();
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.locator('[data-view="application"]').click();
    const appSelector = page.getByRole("combobox", { name: "Selected application" });
    const observedTotals = page.getByRole("row", { name: /^Since observation began/ }).getByRole("cell");
    await page.locator('#traffic-observation-data[data-application="primary"]').waitFor();
    assert.deepEqual(await observedTotals.allTextContents(), ["103", "103", "0", "0", "0"]);
    await page.getByText("Busiest clients and routes", { exact: true }).click();
    assert.match(await page.locator("#traffic-client-warning").innerText(), /may represent shared NAT or one busy client/);
    assert.deepEqual(await page.locator("#traffic-client-groups td").allTextContents(), ["127.0.0.1", "103", "100%"]);
    assert.match(await page.locator("#traffic-route-groups").innerText(), /GET Route [a-f0-9]{32}/);
    assert.doesNotMatch(await page.locator("#traffic-route-groups").innerText(), /blocked-fixture|private-fixture-value/);
    await appSelector.selectOption("rate-fixture");
    await page.locator('#traffic-observation-data[data-application="rate-fixture"]').waitFor();
    assert.deepEqual(await observedTotals.allTextContents(), ["2", "1", "1", "0", "0"]);
    assert.match(await page.locator("#traffic-observation-protection").innerText(), /Application requests: 1\/s, burst 1/);
    const coverage = await page.locator("#traffic-observation-coverage").innerText();
    assert.match(coverage, /too short for a rate recommendation/);
    assert.match(coverage, /too little traffic for a rate recommendation/);
    assert.match(coverage, /Active admission controls refused 1 attempt since observation began/);
    await page.getByText("Demand and bursts", { exact: true }).click();
    await page.locator("#traffic-observation-summary").waitFor();
    assert.deepEqual(
      await page.locator("#traffic-observation-summary th").allTextContents(),
      ["1 second", "1 minute", "1 hour"],
    );
    await page.waitForFunction(() =>
      document.querySelector("#traffic-observation-burst").textContent.includes("2 attempted / 1 admitted"),
    );
    await page.getByRole("button", { name: "Calculate application limit" }).click();
    const proposal = page.getByRole("dialog", { name: "Advisory application limit" });
    await proposal.getByLabel("Measured sustained ceiling (requests/sec)").fill("20");
    await proposal.getByLabel("Measured burst ceiling (request credits)").fill("40");
    await proposal.getByLabel(/This observation includes representative business traffic/).check();
    await proposal.getByLabel("Estimate a client limit from this application's attributed lab trace.").check();
    await proposal.getByRole("button", { name: "Calculate proposal" }).click();
    await proposal.getByText("Proposal withheld.", { exact: true }).waitFor();
    assert.match(await proposal.innerText(), /Existing admission limits refused traffic/);
    assert.match(await proposal.innerText(), /Current: 1 req\/s · burst 1/);
    assert.match(await proposal.innerText(), /An application candidate is required before estimating a client limit/);
    assert.equal(await proposal.getByRole("button", { name: "Run shadow replay" }).isHidden(), true);
    // The short fixture cannot qualify a proposal. Supply a candidate for the
    // browser flow while keeping the replay on the real gateway endpoint.
    await page.route("**/api/v1/traffic-proposal?*", async (route) => {
      const response = await route.fetch();
      const observed = await response.json();
      await route.fulfill({ response, json: {
        ...observed, candidate: { per_second: 2, burst: 2 }, blockers: [],
        client: {
          current: { per_second: 1, burst: 1 }, candidate: { per_second: 1, burst: 1 },
          trace_attempts: 120, distinct_clients: 3, blockers: [],
        },
      } });
    }, { times: 1 });
    await proposal.getByRole("button", { name: "Calculate proposal" }).click();
    await proposal.getByText(/Client candidate: 1 req\/s · burst 1/).waitFor();
    assert.equal(await proposal.getByLabel("Candidate client requests/sec").inputValue(), "1");
    assert.equal(await proposal.getByLabel("Candidate client burst").inputValue(), "1");
    await proposal.getByLabel("Candidate client requests/sec").fill("");
    await proposal.getByLabel("Candidate client burst").fill("");
    await proposal.getByLabel("Arrival trace (JSON)").setInputFiles({
      name: "arrival-trace.json", mimeType: "application/json", buffer: Buffer.from("[0,0,0,500000000]"),
    });
    await proposal.getByText("This trace comes from a separate run of representative workflows.").click();
    await proposal.getByRole("button", { name: "Run shadow replay" }).click();
    await proposal.getByText(/Current application bucket refused 3 .*Candidate refused 1/).waitFor();
    const shadowDownload = page.waitForEvent("download");
    await proposal.getByRole("button", { name: "Download replay results" }).click();
    const replay = JSON.parse(await fs.readFile(await (await shadowDownload).path(), "utf8"));
    assert.deepEqual(replay.candidate_refused_rows, [3]);
    assert.deepEqual(replay.current_refused_rows, [2, 3, 4]);
    assert.equal(replay.newly_refused, 0);
    assert.equal(replay.no_longer_refused, 2);
    await proposal.getByLabel("Arrival trace (JSON)").setInputFiles({
      name: "shared-ip-trace.json", mimeType: "application/json",
      buffer: Buffer.from('{"offsets_ns":[0,0,0,500000000],"client_aliases":[1,1,2,1]}'),
    });
    await proposal.getByLabel("Candidate client requests/sec").fill("1");
    await proposal.getByLabel("Candidate client burst").fill("1");
    await proposal.getByRole("button", { name: "Run shadow replay" }).click();
    await proposal.getByText(/Candidate causes: Client request limit × 2.*Most affected client alias: 1/).waitFor();
    await proposal.getByRole("button", { name: "Apply reviewed limits" }).waitFor();
    assert.match(await proposal.locator("#traffic-review-comparison").innerText(), /Application\s+1 req\/s · burst 1\s+2 req\/s · burst 2/);
    const reviewedDownload = page.waitForEvent("download");
    await proposal.getByRole("button", { name: "Download replay results" }).click();
    const reviewedReport = JSON.parse(await fs.readFile(await (await reviewedDownload).path(), "utf8"));
    assert.equal(Object.hasOwn(reviewedReport, "review_receipt"), false);
    await proposal.getByLabel("Approval reason").fill("Verify reviewed rates on the isolated fixture");
    await proposal.getByLabel(/I reviewed the replay results and approve these settings/).check();
    await proposal.getByRole("button", { name: "Apply reviewed limits" }).click();
    await page.getByRole("status").filter({ hasText: "Reviewed limits are active in revision 2" }).waitFor();
    const readPolicy = () => fs.readFile(config, "utf8").then(JSON.parse);
    let active = await readPolicy();
    assert.equal(active.applications.find((app) => app.application_id === "rate-fixture").traffic_controls.requests_per_second, 2);
    await page.locator('[data-view="history"]').click();
    await page.locator("#policy-history tr").filter({
      has: page.getByRole("cell", { name: "r1", exact: true }),
    }).getByRole("button", { name: "Compare" }).click();
    await page.locator("#rollback-reason").fill("Restore fixture rates after review test");
    await page.getByRole("button", { name: "Restore as new revision", exact: true }).click();
    await page.getByRole("status").filter({ hasText: "Previous settings restored as revision 3" }).waitFor();
    active = await readPolicy();
    assert.equal(active.applications.find((app) => app.application_id === "rate-fixture").traffic_controls.requests_per_second, 1);
    await page.locator('[data-view="application"]').click();
    await page.locator("#application-selector").selectOption("primary");
    await page.locator('[data-view="rules"]').click();
    const addRule = page.getByRole("button", { name: "Add path rule" });
    await addRule.click();
    const first = page.getByRole("group", { name: "Priority 1" });
    const second = page.getByRole("group", { name: "Priority 2" });
    await first.getByLabel("Rule ID").fill("deny-review");
    await first.getByLabel("Path", { exact: true }).fill("/review");
    await first.getByLabel("Path match").selectOption("prefix");
    await addRule.click();
    await second.getByLabel("Rule ID").fill("allow-local-review");
    await second.getByLabel("Path", { exact: true }).fill("/review/allowed");
    await second.getByLabel("HTTP method").fill("GET");
    await second.getByLabel("Source CIDR (optional)").fill("127.0.0.1/32");
    await second.getByLabel("Action").selectOption("allow_log");
    await second.getByRole("button", { name: "Move up" }).click();
    assert.equal(await first.getByLabel("Rule ID").inputValue(), "allow-local-review");
    await page.getByRole("button", { name: "Validate policy" }).click();
    await page.getByRole("status").filter({ hasText: "Policy compiled successfully." }).waitFor();
    assert.equal((await readPolicy()).revision, 3);
    await page.locator("#change-reason").fill("Verify ordered application path rules");
    await page.getByRole("button", { name: "Save & apply" }).click();
    await page.getByRole("status").filter({ hasText: "New requests use revision 4." }).waitFor();
    active = await readPolicy();
    assert.deepEqual(active.applications[0].policy.path_access_rules.map((rule) => rule.id), ["allow-local-review", "deny-review"]);
    assert.equal(active.applications[1].policy.path_access_rules, undefined);
    assert.equal((await fixtureRequest("/review", "fixture.test")).statusCode, 403);
    assert.equal((await fixtureRequest("/review/allowed", "fixture.test")).statusCode, 200);
    await page.locator('[data-view="events"]').click();
    await page.getByLabel("Filter action").selectOption("access_allowed");
    const pathEvent = page.getByRole("row").filter({ hasText: "allow-local-review" });
    await pathEvent.click();
    assert.match(await page.locator("#event-detail").innerText(), /Path access decision\s+Allow and log/);
    await page.keyboard.press("Escape");
    await page.getByLabel("Filter action").selectOption("blocked");
    await page.getByRole("row").filter({ hasText: /\/review\s*403/ }).filter({ hasText: "deny-review" }).click();
    const eventDialog = page.getByRole("dialog", { name: "Event details" });
    await eventDialog.getByLabel("Block reason").fill("Verify shared source scope");
    await eventDialog.getByLabel(/I understand that this blocks everyone/).check();
    await eventDialog.getByRole("button", { name: "Apply temporary block" }).click();
    await eventDialog.getByRole("status").filter({ hasText: "Client blocked until" }).waitFor();
    assert.equal((await fixtureRequest("/", "fixture.test")).statusCode, 403);
    assert.equal((await fixtureRequest("/", "rate.fixture.test")).statusCode, 200);
    await page.keyboard.press("Escape");
    await page.getByText("Temporary client blocks", { exact: true }).click();
    const blocks = page.locator("#temporary-block-list");
    await blocks.getByText("primary · 127.0.0.1").waitFor();
    assert.match(await blocks.innerText(), /Expires .*Trigger path-.*Verify shared source scope/);
    await blocks.getByLabel("Release reason").fill("Review completed");
    await blocks.getByRole("button", { name: "Release block" }).click();
    await page.getByRole("status").filter({ hasText: "Temporary block released." }).waitFor();
    assert.equal((await fixtureRequest("/", "fixture.test")).statusCode, 200);
    await page.locator('[data-view="history"]').click();
    await page.locator("#policy-history tr").filter({
      has: page.getByRole("cell", { name: "r3", exact: true }),
    }).getByRole("button", { name: "Compare" }).click();
    await page.locator("#rollback-reason").fill("Restore fixture policy after path access test");
    await page.getByRole("button", { name: "Restore as new revision", exact: true }).click();
    await page.getByRole("status").filter({ hasText: "Previous settings restored as revision 5" }).waitFor();
    assert.equal((await fixtureRequest("/review", "fixture.test")).statusCode, 200);
    assert.deepEqual(errors, []);
    console.log("PASS: event drill-down, traffic learning, shadow replay, reviewed rates, path access, temporary blocks and policy rollback");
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

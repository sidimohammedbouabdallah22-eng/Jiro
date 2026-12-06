"use strict";
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
let config = null,
  events = [],
  dirty = false,
  busy = false,
  signedIn = false;
let draftPathRules = [];
let draftExceptions = [],
  editingException = -1,
  comparedRevision = null;
let eventExceptionSource = null;
let activeDraftReview = null;
let dockerDiscoveryProject = "";
let stagedPolicyView = null;
let storedEvents = [],
  nextBefore = 0,
  eventSearchTimer,
  eventQueryGeneration = 0;
let advancedEventFilters = {};
let trafficObservationRequest = 0;
let activeTrafficObservation = null;
let proposalObservation = null;
let trafficReplayCandidate = null;
let trafficReplayReport = null;
let auditEntries = [];
let authenticationOptions = {oidc:false,passkeys:false};
let currentUser = { role: "viewer", bootstrap: false },
  accountDocument = null;
const trafficKeys = [
  "requests_per_second",
  "burst",
  "client_requests_per_second",
  "client_burst",
  "client_body_kib_per_second",
  "client_body_burst_kib",
  "max_concurrent",
  "max_client_concurrent",
  "max_client_buffer_mib",
  "admission_wait_ms",
];
let selectedApplicationID = null,
  comparedSchema = null;
const applicationPolicyKeys = [
  "mode",
  "paranoia",
  "inbound_threshold",
  "outbound_threshold",
  "request_limit",
  "response_limit",
  "inspect_response",
  "exclusions",
  "custom_rules",
  "scoped_exceptions",
  "path_access_rules",
];
function editedConfig(deployment = config) {
  if (deployment.schema_version === 1) return deployment;
  const app =
    deployment.applications.find(
      (app) => app.application_id === selectedApplicationID,
    ) || deployment.applications[0];
  return {
    schema_version: 1,
    revision: deployment.revision,
    application_id: app.application_id,
    name: app.name,
    upstream: app.upstream,
    ...app.policy,
    traffic_controls: app.traffic_controls,
    upstream_pool: app.upstream_pool,
  };
}
function applicationFromForm(leaf, hosts) {
  const policy = {};
  for (const key of applicationPolicyKeys) policy[key] = leaf[key];
  return {
    application_id: leaf.application_id,
    name: leaf.name,
    hosts,
    upstream: leaf.upstream,
    policy,
    ...(leaf.upstream_pool ? {upstream_pool: leaf.upstream_pool} : {}),
    ...(leaf.traffic_controls
      ? { traffic_controls: leaf.traffic_controls }
      : {}),
  };
}
function hostnames(value) {
  return value
    .split(/[,\s]+/)
    .filter(Boolean)
    .map((host) => host.toLowerCase().replace(/\.$/, ""));
}
function applicationControls() {
  const apps = config.schema_version === 2 ? config.applications : [config];
  $("#new-application").disabled =
    busy ||
    currentUser.role === "viewer" ||
    config.schema_version === 1 ||
    apps.length >= 8 || !!currentUser.access;
  $("#remove-application").disabled =
    busy || currentUser.role === "viewer" || apps.length <= 1 || !!currentUser.access;
}
function addPoolRow(backend = {}) {
  const row = document.createElement("div");
  row.className = "field-grid pool-backend";
  for (const [key, title] of [["id", "Backend ID"], ["url", "Backend URL"], ["tls_server_name", "TLS server name override"]]) {
    const label = document.createElement("label");
    const input = document.createElement("input");
    input.dataset.backendField = key;
    input.value = backend[key] || "";
    input.maxLength = key === "url" ? 2048 : 253;
    input.required = key !== "tls_server_name";
    if (key === "url") input.type = "url";
    label.append(document.createTextNode(title), input);
    row.append(label);
  }
  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "secondary";
  remove.textContent = "Remove backend";
  remove.addEventListener("click", () => { row.remove(); dirty = true; draftStatus(); poolControls(); });
  row.append(remove);
  $("#pool-backends").append(row);
}
function fillPoolForm(application) {
  const pool = application?.upstream_pool;
  $("#pool-enabled").checked = !!pool;
  $("#pool-threshold").value = pool?.failure_threshold || 3;
  $("#pool-cooldown").value = pool?.cooldown_seconds || 30;
  $("#pool-header-timeout").value = pool?.header_timeout_seconds || 30;
  $("#pool-backends").replaceChildren();
  for (const backend of pool?.backends || [{id:"primary",url:editedConfig().upstream}]) addPoolRow(backend);
  poolControls();
}
function poolControls() {
  const readOnly = busy || currentUser.role === "viewer" || !!currentUser.access || config?.schema_version !== 2;
  $("#pool-enabled").disabled = readOnly;
  $("#pool-settings").hidden = !$("#pool-enabled").checked;
  $$("#pool-settings input, #pool-settings button").forEach((input) => { input.disabled = readOnly || !$("#pool-enabled").checked; });
  $("#add-pool-backend").disabled = readOnly || $$(".pool-backend").length >= 8;
}
function readPoolForm() {
  const backends = $$(".pool-backend").map((row) => Object.fromEntries([...row.querySelectorAll("input")].map((input) => [input.dataset.backendField, input.value.trim()])));
  if (!backends.length) throw new Error("A pool requires at least one backend.");
  return {backends, failure_threshold:Number($("#pool-threshold").value), cooldown_seconds:Number($("#pool-cooldown").value), header_timeout_seconds:Number($("#pool-header-timeout").value)};
}
function renderUpstreams(status) {
  const application = status.applications.find((application) => application.application_id === selectedApplicationID);
  $("#pool-observations").textContent = application?.backends.map((backend) => `${backend.id} · ${backend.state.replaceAll("_", " ")} · ${backend.consecutive_failures} failures`).join(" | ") || "No backend observations for this application.";
}
function renderTrafficSummary(summary) {
  const labels = { 1: "1 second", 60: "1 minute", 3600: "1 hour" };
  const number = new Intl.NumberFormat(undefined, { maximumFractionDigits: 2 });
  $("#traffic-observation-summary").replaceChildren(...summary.intervals.map((interval) => {
    const row = document.createElement("tr");
    const label = document.createElement("th");
    label.scope = "row";
    label.textContent = labels[interval.interval_seconds];
    const complete = document.createElement("td");
    complete.textContent = interval.complete;
    row.append(label, complete);
    for (const metric of ["mean", "p95", "busy_p95", "peak"]) {
      const cell = document.createElement("td");
      cell.textContent = (metric === "busy_p95" ? interval.active : interval.complete)
        ? number.format(interval.attempted[metric]) + " / " + number.format(interval.admitted[metric])
        : "—";
      if (metric === "peak" && interval.attempted.peak_from)
        cell.title = "Attempted peak began at " + new Date(interval.attempted.peak_from).toLocaleString();
      row.append(cell);
    }
    return row;
  }));
  const { burst, coverage } = summary;
  const countLabel = (count, label) => number.format(count) + " " + label + (count === 1 ? "" : "s");
  $("#traffic-observation-burst").textContent = burst
    ? "Busiest " + burst.duration_seconds + " seconds began at " +
      new Date(burst.from).toLocaleTimeString() + " · " + number.format(burst.attempted) +
      " attempted / " + number.format(burst.admitted) + " admitted"
    : "A burst summary needs at least five complete seconds and some attempted traffic.";
  const context = [
    countLabel(coverage.completed_minutes, "complete minute") + " in view",
    coverage.active_minutes + " with traffic",
    countLabel(coverage.attempted, "attempt"),
  ];
  const warnings = [
    coverage.short && "Sample is too short for a rate recommendation.",
    coverage.sparse && "Sample has too little traffic for a rate recommendation.",
    coverage.admission_refusals > 0 &&
      "Active admission controls refused " + countLabel(coverage.admission_refusals, "attempt") + " since observation began.",
  ].filter(Boolean);
  $("#traffic-observation-coverage").textContent = context.join(" · ") + ". " +
    (warnings.join(" ") || "Sample meets the initial coverage check.");
}
function renderTrafficGroups(target, groups) {
  const rows = groups.items.map(({ label, attempts }) => {
    const row = document.createElement("tr");
    const amount = (groups.approximate ? "≥" : "") + attempts.toLocaleString();
    const share = Math.floor(attempts / groups.total * 1000) / 10;
    for (const value of [label, amount, (groups.approximate ? "≥" : "") + share.toLocaleString() + "%"]) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    return row;
  });
  if (rows.length === 0) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 3;
    cell.textContent = "No retained groups.";
    row.append(cell);
    rows.push(row);
  }
  $(target).replaceChildren(...rows);
}
function renderTrafficBreakdown(breakdown, attempts) {
  const { clients, routes, attribution } = breakdown;
  renderTrafficGroups("#traffic-client-groups", clients);
  renderTrafficGroups("#traffic-route-groups", routes);
  $("#traffic-attribution").textContent = [
    attribution.direct.toLocaleString() + " direct",
    attribution.forwarded.toLocaleString() + " from trusted forwarding",
    attribution.missing_forwarding.toLocaleString() + " missing forwarding",
    attribution.invalid_forwarding.toLocaleString() + " invalid forwarding",
    attribution.unknown_peer.toLocaleString() + " unknown peer",
  ].join(" · ");
  const clientNotes = [
    clients.total < attempts && "Client rankings cover only attempts with an attributable address.",
    breakdown.concentrated_client &&
      "One IP accounts for at least half of attributed traffic. It may represent shared NAT or one busy client.",
    clients.approximate && "Client counts are lower bounds because the group limit was reached.",
  ].filter(Boolean);
  $("#traffic-client-warning").textContent = clientNotes.join(" ");
  $("#traffic-route-coverage").textContent = [
    routes.total.toLocaleString() + " of " + attempts.toLocaleString() + " attempts grouped.",
    routes.approximate && "Route counts are lower bounds because the group limit was reached.",
  ].filter(Boolean).join(" ");
}
const trafficProposalBlockers = {
  hostname_routing_required: "Configure hostname routing before setting per-application limits.",
  representative_evidence_required: "Confirm that the observation and ceilings represent this deployment and workload.",
  insufficient_coverage: "Collect a longer or more active sample before calculating a limit.",
  admission_constrained: "Existing admission limits refused traffic during this observation. Review the refusals and collect a representative sample.",
  insufficient_burst_sample: "Collect at least 30 complete seconds, including an active interval, to estimate burst demand.",
  sustained_capacity_below_demand: "The measured sustained ceiling is below the observed demand plus headroom.",
  burst_capacity_below_demand: "The measured burst ceiling is below the observed burst demand plus headroom.",
  burst_outside_policy_bounds: "The required burst exceeds Jiro’s ten-minute credit bound at the proposed rate.",
  application_candidate_required: "An application candidate is required before estimating a client limit.",
  client_trace_truncated: "The capture dropped arrivals. Collect a complete trace before estimating a client limit.",
  insufficient_client_trace: "Collect at least 100 arrivals across five active minutes, with a trace spanning five minutes to 24 hours.",
  incomplete_client_attribution: "Some trace arrivals have incomplete client attribution. Review the trusted proxy setup before proposing a client limit.",
  shared_ip_review_required: "One effective IP accounts for at least half of this trace. Review proxy attribution and peak shared-IP traffic before continuing.",
  no_distinct_client_limit: "The busiest IP needs a rate or burst that leaves no distinct client limit under this application candidate.",
  candidate_refused_calibration: "The combined candidate refused traffic in the calibration trace. Review the settings and collect new evidence.",
};
$("#traffic-propose-client").addEventListener("change", (event) => {
  $("#traffic-shared-client-review").hidden = !event.target.checked;
});
function resetTrafficReplay() {
  trafficReplayCandidate = null;
  trafficReplayReport = null;
  $("#traffic-replay-controls").hidden = true;
  $("#traffic-replay-trace").value = "";
  $("#traffic-replay-separate").checked = false;
  $("#traffic-replay-client-rate").value = "";
  $("#traffic-replay-client-burst").value = "";
  $("#traffic-replay-status").textContent = "";
  $("#export-traffic-replay").hidden = true;
  $("#run-traffic-replay").disabled = false;
  resetTrafficReview();
}
function resetTrafficReview() {
  $("#traffic-review").hidden = true;
  $("#traffic-review-reason").value = "";
  $("#traffic-review-approved").checked = false;
  $("#traffic-review-error").textContent = "";
  $("#apply-traffic-review").disabled = false;
}
function showTrafficReview(report) {
  if (!report.review_receipt) return;
  const formatPair = ({ per_second, burst }) => per_second ? per_second + " req/s · burst " + burst : "Off";
  const limits = [["Application", formatPair(report.current), formatPair(report.candidate)]];
  if (report.candidate_client) limits.push(["Client", formatPair(report.current_client), formatPair(report.candidate_client)]);
  else limits.push(["Client", "Off", "Off"]);
  $("#traffic-review-comparison").replaceChildren(...limits.map((values) => {
    const row = document.createElement("tr");
    for (const value of values) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    return row;
  }));
  $("#traffic-review-evidence").textContent = "Revision " + report.policy_revision + " · " +
    report.attempts.toLocaleString() + " replayed · " + report.candidate_refused_rows.length.toLocaleString() +
    " candidate refusals · " + report.newly_refused.toLocaleString() + " newly refused";
  $("#traffic-review").hidden = false;
}
$("#open-traffic-proposal").addEventListener("click", () => {
  if (activeTrafficObservation?.application_id !== selectedApplicationID) return;
  proposalObservation = { ...activeTrafficObservation };
  $("#traffic-proposal-form").reset();
  $("#traffic-shared-client-review").hidden = true;
  resetTrafficReplay();
  $("#calculate-traffic-proposal").disabled = false;
  $("#traffic-proposal-result").hidden = true;
  $("#traffic-proposal-scope").textContent = proposalObservation.application_id +
    " · Policy revision " + proposalObservation.policy_revision;
  $("#traffic-proposal-dialog").showModal();
});
$("#close-traffic-proposal").addEventListener("click", () => $("#traffic-proposal-dialog").close());
$("#traffic-proposal-dialog").addEventListener("close", () => {
  proposalObservation = null;
  resetTrafficReplay();
});
$("#traffic-proposal-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const sample = proposalObservation;
  if (!sample) return;
  const button = $("#calculate-traffic-proposal");
  const result = $("#traffic-proposal-result");
  const status = $("#traffic-proposal-status");
  const values = $("#traffic-proposal-values");
  const blockers = $("#traffic-proposal-blockers");
  const clientStatus = $("#traffic-client-proposal");
  const clientBlockers = $("#traffic-client-proposal-blockers");
  resetTrafficReplay();
  button.disabled = true;
  status.textContent = "Calculating proposal…";
  values.textContent = "";
  blockers.replaceChildren();
  clientStatus.textContent = "";
  clientBlockers.replaceChildren();
  result.hidden = false;
  try {
    const query = new URLSearchParams({
      application: sample.application_id,
      policy_revision: sample.policy_revision,
      started_at: sample.started_at,
      sustained_rps: $("#traffic-capacity-rate").value,
      burst: $("#traffic-capacity-burst").value,
      representative: $("#traffic-capacity-confirmed").checked,
      client: $("#traffic-propose-client").checked,
      shared_ip_reviewed: $("#traffic-shared-client-reviewed").checked,
    });
    const proposal = await api("traffic-proposal?" + query);
    if (sample !== proposalObservation) return;
    if (proposal.candidate && ["administrator", "operator"].includes(currentUser.role)) {
      trafficReplayCandidate = proposal.candidate;
      $("#traffic-replay-controls").hidden = false;
      if (proposal.client?.candidate) {
        $("#traffic-replay-client-rate").value = proposal.client.candidate.per_second;
        $("#traffic-replay-client-burst").value = proposal.client.candidate.burst;
      }
    }
    const format = ({ per_second, burst }) => per_second
      ? per_second.toLocaleString() + " req/s · burst " + burst.toLocaleString()
      : "Off";
    status.textContent = proposal.candidate
      ? "Candidate: " + format(proposal.candidate) + ". Review in shadow mode before applying."
      : "Proposal withheld.";
    const details = [
      "Current: " + format(proposal.current),
      "Measured ceilings supplied: " + format(proposal.capacity),
    ];
    if (proposal.peak_minute_attempts) {
      details.push("Peak minute: " + proposal.peak_minute_attempts.toLocaleString() + " attempts",
        "Observed burst demand: " + proposal.observed_burst_demand.toLocaleString() + " credits",
        "Demand with 20% headroom: " + proposal.demand_rate.toLocaleString() +
          " requests/sec and " + proposal.demand_burst.toLocaleString() + " credits");
    }
    values.textContent = details.join(" · ");
    blockers.replaceChildren(...proposal.blockers.map((reason) => {
      const item = document.createElement("li");
      item.textContent = trafficProposalBlockers[reason] || "The available evidence did not support a proposal.";
      return item;
    }));
    if (proposal.client) {
      const client = proposal.client;
      clientStatus.textContent = (client.candidate
        ? "Client candidate: " + format(client.candidate) + " · " + client.trace_attempts.toLocaleString() +
          " arrivals across " + client.distinct_clients.toLocaleString() + " effective IPs"
        : "Client proposal withheld") + " · Current client: " + format(client.current);
      if (client.candidate && client.peak_minute_attempts) {
        clientStatus.textContent += " · Busiest IP minute: " + client.peak_minute_attempts.toLocaleString() +
          " attempts · Observed burst demand: " + client.observed_burst_demand.toLocaleString() +
          " credits before headroom";
      }
      clientBlockers.replaceChildren(...client.blockers.map((reason) => {
        const item = document.createElement("li");
        item.textContent = trafficProposalBlockers[reason] || "The trace did not support a client proposal.";
        return item;
      }));
    }
  } catch (error) {
    if (sample === proposalObservation) status.textContent = error.message;
  } finally {
    if (sample === proposalObservation) button.disabled = false;
  }
});
$("#run-traffic-replay").addEventListener("click", async () => {
  const sample = proposalObservation;
  const candidate = trafficReplayCandidate;
  if (!sample || !candidate) return;
  const output = $("#traffic-replay-status");
  const button = $("#run-traffic-replay");
  const file = $("#traffic-replay-trace").files[0];
  const separate = $("#traffic-replay-separate").checked;
  const clientRate = $("#traffic-replay-client-rate").value;
  const clientBurst = $("#traffic-replay-client-burst").value;
  const sameCandidate = () => sample === proposalObservation && candidate === trafficReplayCandidate;
  const stillCurrent = () => sameCandidate() && $("#traffic-replay-trace").files[0] === file &&
    $("#traffic-replay-separate").checked === separate &&
    $("#traffic-replay-client-rate").value === clientRate && $("#traffic-replay-client-burst").value === clientBurst;
  trafficReplayReport = null;
  resetTrafficReview();
  $("#export-traffic-replay").hidden = true;
  if (!file || file.size > 192 * 1024 || !separate) {
    output.textContent = "Choose a trace no larger than 192 KiB and confirm that it is a separate sample.";
    return;
  }
  button.disabled = true;
  output.textContent = "Running shadow replay…";
  try {
    const trace = JSON.parse(await file.text());
    if (!stillCurrent()) return;
    const offsets = Array.isArray(trace) ? trace : trace?.offsets_ns;
    const aliases = Array.isArray(trace) ? undefined : trace?.client_aliases;
    if (!Array.isArray(offsets) || offsets.length === 0 || offsets.length > 8000 ||
        offsets.some((value, i) => !Number.isSafeInteger(value) || value < 0 || (i && offsets[i-1] > value)) ||
        offsets[0] !== 0 || offsets.at(-1) > 86400000000000) {
      throw new Error("Use an ordered JSON array of 1–8,000 integer nanosecond offsets starting at zero and spanning up to 24 hours.");
    }
    if (trace?.dropped > 0) throw new Error("This capture dropped arrivals. Record a shorter qualifying trace.");
    if (aliases !== undefined && (!Array.isArray(aliases) || aliases.length !== offsets.length ||
        aliases.some((alias) => !Number.isSafeInteger(alias) || alias < 1 || alias > 8000))) {
      throw new Error("Combined replay requires one attributed client alias from 1 to 8,000 per arrival.");
    }
    const hasClientCandidate = clientRate !== "" || clientBurst !== "";
    if (hasClientCandidate && (!aliases || clientRate === "" || clientBurst === "")) {
      throw new Error("Supply both proposed client values and a trace with client aliases.");
    }
    const report = await api("traffic-replay?" + new URLSearchParams({ application: sample.application_id }), "POST", {
      policy_revision: sample.policy_revision,
      started_at: sample.started_at,
      candidate,
      separate_sample: separate,
      offsets_ns: offsets,
      client_aliases: aliases,
      candidate_client: hasClientCandidate ? { per_second: Number(clientRate), burst: Number(clientBurst) } : undefined,
    });
    if (!stillCurrent()) return;
    const outcome = (rows) => rows.length.toLocaleString() + " (" +
      (rows.length / report.attempts).toLocaleString(undefined, { style: "percent", maximumFractionDigits: 2 }) + ")";
    const first = report.candidate_refused_rows.slice(0, 10);
    output.textContent = report.attempts.toLocaleString() + " attempts · " +
      (report.candidate_client ? "Current application and client buckets refused " : "Current application bucket refused ") +
      outcome(report.current_refused_rows) + " · Candidate refused " +
      outcome(report.candidate_refused_rows) + " · Newly refused " +
      report.newly_refused.toLocaleString() + " · No longer refused " +
      report.no_longer_refused.toLocaleString() +
      (first.length ? " · First candidate refusal rows: " + first.join(", ") : "");
    if (report.candidate_client) {
      const causes = Object.entries(report.candidate_refusal_causes)
        .map(([cause, rows]) => rateCauseLabel(cause) + " × " + rows.length.toLocaleString());
      if (causes.length) output.textContent += " · Candidate causes: " + causes.join(", ");
      const group = report.client_impact?.[0];
      if (group?.candidate_refused > 0) output.textContent += " · Most affected client alias: " + group.alias +
        " (" + group.candidate_refused + " of " + group.attempts + " attempts refused). An alias may represent a shared IP.";
    }
    trafficReplayReport = report;
    $("#export-traffic-replay").hidden = false;
    showTrafficReview(report);
    if (!report.review_receipt) output.textContent += " · Use a trace with client aliases to review activation while client limits are active.";
  } catch (error) {
    if (stillCurrent()) output.textContent = error instanceof SyntaxError ? "The trace must contain valid JSON." : error.message;
  } finally {
    if (sameCandidate()) button.disabled = false;
  }
});
for (const id of ["#traffic-replay-trace", "#traffic-replay-separate", "#traffic-replay-client-rate", "#traffic-replay-client-burst"]) {
  $(id).addEventListener("change", () => {
    trafficReplayReport = null;
    resetTrafficReview();
    $("#traffic-replay-status").textContent = "";
    $("#export-traffic-replay").hidden = true;
  });
}
$("#export-traffic-replay").addEventListener("click", () => {
  if (trafficReplayReport) {
    const { review_receipt, ...report } = trafficReplayReport;
    download("jiro-shadow-replay.json", report);
  }
});
$("#apply-traffic-review").addEventListener("click", async () => {
  const review = trafficReplayReport;
  if (!review?.review_receipt || busy) return;
  const status = $("#traffic-review-error");
  if (dirty) {
    status.textContent = "Save or discard your policy draft before applying reviewed limits.";
    return;
  }
  const reason = $("#traffic-review-reason").value.trim();
  const approved = $("#traffic-review-approved").checked;
  if (!reason || !approved) {
    status.textContent = "Enter an approval reason and confirm the reviewed change.";
    return;
  }
  $("#apply-traffic-review").disabled = true;
  lock(true);
  status.textContent = "Validating and applying the reviewed limits…";
  try {
    config = await api("traffic-review/apply", "POST", { receipt: review.review_receipt, reason, approved });
    fillForm();
    renderPolicy();
    $("#traffic-proposal-dialog").close();
    const rollback = currentUser.access
      ? "An operator with deployment-wide access can restore revision " + review.policy_revision + " from Policy history."
      : "Restore revision " + review.policy_revision + " from Policy history to roll back.";
    notice("Reviewed limits are active in revision " + config.revision + ". " + rollback);
  } catch (error) {
    status.textContent = error.message;
  } finally {
    $("#apply-traffic-review").disabled = false;
    lock(false);
  }
});
async function loadTrafficObservation() {
  if (!signedIn || !selectedApplicationID || $('[data-page="application"]').hidden) return;
  const id = selectedApplicationID;
  const generation = ++trafficObservationRequest;
  const status = $("#traffic-observation-status");
  const data = $("#traffic-observation-data");
  if (data.dataset.application !== id) {
    activeTrafficObservation = null;
    data.hidden = true;
    status.textContent = "Loading traffic observation…";
  }
  const stillSelected = () => signedIn && id === selectedApplicationID && generation === trafficObservationRequest;
  try {
    const observation = await api("traffic-observation?application=" + encodeURIComponent(id));
    if (!stillSelected()) return;
    if (proposalObservation && (observation.started_at !== proposalObservation.started_at ||
        observation.policy_revision !== proposalObservation.policy_revision)) {
      proposalObservation = null;
      resetTrafficReplay();
      $("#calculate-traffic-proposal").disabled = true;
      $("#traffic-proposal-result").hidden = false;
      $("#traffic-proposal-status").textContent = "Observation changed. Close and reopen the calculator with current evidence.";
      $("#traffic-proposal-values").textContent = "";
      $("#traffic-proposal-blockers").replaceChildren();
      $("#traffic-client-proposal").textContent = "";
      $("#traffic-client-proposal-blockers").replaceChildren();
    }
    activeTrafficObservation = observation;
    const counts = ["attempted", "admitted", "rate_refused", "capacity_refused", "tracking_refused"];
    const periods = [
      ["Since observation began", [observation.totals]],
      ["Recent seconds", observation.seconds],
      ["Recent minutes", observation.minutes],
      ["Recent hours", observation.hours],
    ];
    $("#traffic-observation-rows").replaceChildren(...periods.map(([label, samples]) => {
      const row = document.createElement("tr");
      const period = document.createElement("th");
      period.scope = "row";
      period.textContent = label;
      row.append(period);
      for (const count of counts) {
        const cell = document.createElement("td");
        cell.textContent = samples.reduce((total, sample) => total + sample[count], 0).toLocaleString();
        row.append(cell);
      }
      return row;
    }));
    const rates = observation.rates;
    const rate = ({ per_second: value, burst }, unit) => value ? value.toLocaleString() + unit + ", burst " + burst.toLocaleString() : "Off";
    $("#traffic-observation-protection").textContent = [
      "Inspection: " + observation.inspection_mode,
      "Application requests: " + rate(rates.application_requests, "/s"),
      "Client requests: " + rate(rates.client_requests, "/s"),
      "Client body: " + rate(rates.client_body_kib, " KiB/s"),
    ].join(" · ");
    renderTrafficSummary(observation.summary);
    renderTrafficBreakdown(observation.breakdown, observation.totals.attempted);
    const started = new Date(observation.started_at).toLocaleString();
    status.textContent = "Current revision " + observation.policy_revision + " · Observing since " + started +
      " · Up to 60 seconds, 60 minutes and 24 hours of intervals. The current interval may be partial.";
    data.dataset.application = id;
    data.hidden = false;
  } catch (error) {
    if (!stillSelected()) return;
    activeTrafficObservation = null;
    data.hidden = true;
    status.textContent = "Traffic observation unavailable. " + error.message;
  }
}
$("#pool-enabled").addEventListener("change", poolControls);
$("#add-pool-backend").addEventListener("click", () => {
  addPoolRow({id:"backend-" + ($$(".pool-backend").length + 1)});
  dirty = true;
  draftStatus();
  poolControls();
});
const titles = {
  access: [
    "Accounts & access",
    "Manage local identities, permissions and your password.",
  ],
  overview: [
    "Security overview",
    "A clear view of your application perimeter.",
  ],
  application: [
    "Application configuration",
    "Connect your upstream and control traffic limits.",
  ],
  policy: [
    "Security policy",
    "Tune the real OWASP Core Rule Set for your application.",
  ],
  rules: [
    "Rules & exceptions",
    "Investigate, tune, and extend your inspection policy.",
  ],
  events: [
    "Security events",
    "Understand what the firewall observed and why it intervened.",
  ],
  system: [
    "System",
    "Runtime details and the scope of this foundation release.",
  ],
  history: [
    "Policy history",
    "Review changes and restore a previous policy safely.",
  ],
};
function notice(message, error = false) {
  const el = $("#notice");
  el.textContent = message;
  el.classList.toggle("error", error);
  el.hidden = !message;
}
function showLogin() {
  const hadSession = signedIn;
  signedIn = false;
  $("#shell").hidden = true;
  $("#login").hidden = false;
  clearSecuritySecrets();
  if (hadSession) location.reload();
}
async function api(path, method = "GET", data) {
  const res = await fetch("/api/v1/" + path, {
    method,
    credentials: "same-origin",
    headers: method === "GET" ? {} : { "Content-Type": "application/json" },
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  const value = await res.json();
  if (!res.ok) {
    if (res.status === 401 && path !== "login") showLogin();
    throw new Error(value.error || `HTTP ${res.status}`);
  }
  return value;
}
function navigate(route) {
  let [view, query] = route.split("?", 2);
  if (!Object.hasOwn(titles, view)) view = "overview";
  const allowed = currentUser.mfa_enrollment_required ? ["access"] : currentUser.access ? ["application", "policy", "rules", "events", "access"] : Object.keys(titles);
  if (!allowed.includes(view)) view = allowed[0];
  $$("[data-view]").forEach((button) => { button.hidden = !allowed.includes(button.dataset.view); });
  $$("[data-page]").forEach((el) => (el.hidden = el.dataset.page !== view));
  $$("[data-view]").forEach((el) =>
    el.classList.toggle("active", el.dataset.view === view),
  );
  $("#page-title").textContent = titles[view][0];
  $("#page-subtitle").textContent = titles[view][1];
  $("#crumb").textContent =
    view === "rules"
      ? "Rules & exceptions"
      : view[0].toUpperCase() + view.slice(1);
  $("#save-bar").hidden = !["application", "policy", "rules"].includes(view);
  notice("");
  if (view === "history") loadHistory().catch((e) => notice(e.message, true));
  if (view === "application") loadTrafficObservation();
  if (view === "system" && signedIn)
    loadAudit().catch((e) => notice(e.message, true));
  if (view === "access" && signedIn && currentUser.role === "administrator" && !currentUser.mfa_enrollment_required)
    loadAccounts().catch((e) => notice(e.message, true));
  if (view === "access" && signedIn && !currentUser.bootstrap && authenticationOptions.passkeys) loadPasskeys().catch((e) => notice(e.message,true));
  if (view === "events" && signedIn) {
    if ($("#temporary-blocks-panel").open) refreshTemporaryBlocks();
    const action = new URLSearchParams(query).get("action");
    const select = $("#event-action");
    select.value = action || "";
    if (!select.value) select.value = "";
    const saved = history.state?.advancedEventFilters;
    advancedEventFilters = saved?.owner === eventFilterOwner() ? saved.values : {};
    const form = $("#event-filters");
    for (const input of form.querySelectorAll("input"))
      input.value = advancedEventFilters[input.name] || "";
    if (select.value) {
      $("#event-search").value = "";
      $("#event-application").value = "";
      select.focus();
    }
    loadStoredEvents().catch((e) => notice(e.message, true));
  }
}
$$("[data-view]").forEach((el) =>
  el.addEventListener("click", () => (location.hash = el.dataset.view)),
);
$$("[data-go]").forEach((el) =>
  el.addEventListener("click", () => (location.hash = el.dataset.go)),
);
window.addEventListener("hashchange", () => navigate(location.hash.slice(1)));
function draftStatus() {
  $("#draft-status").textContent = dirty ? "Unsaved changes" : "Active policy";
  $("#revision-label").textContent = "Revision " + (config?.revision ?? "—");
}
function fillForm() {
  const apps = config.schema_version === 2 ? config.applications : [config];
  if (!apps.some((app) => app.application_id === selectedApplicationID))
    selectedApplicationID = apps[0].application_id;
  const application = editedConfig();
  for (const key of trafficKeys)
    $("#config-form").elements.namedItem("traffic_" + key).value =
      application.traffic_controls?.[key] || 0;
  const reservation = application.traffic_controls?.client_body_reservation;
  const fields = $("#config-form").elements;
  fields.body_reservation_method.value = reservation?.method || "POST";
  fields.body_reservation_path.value = reservation?.path || "";
  fields.body_reservation_rate.value = reservation?.kib_per_second || 0;
  fields.body_reservation_burst.value = reservation?.burst_kib || 0;
  $("#application-selector").replaceChildren(
    ...apps.map((app) => {
      const option = document.createElement("option");
      option.value = app.application_id;
      option.textContent = app.name;
      return option;
    }),
  );
  $("#application-selector").value = selectedApplicationID;
  $("#selected-application-id").value = selectedApplicationID;
  const selected =
    config.schema_version === 2
      ? apps.find((app) => app.application_id === selectedApplicationID)
      : null;
  $("#config-form").elements.hostnames.value = selected
    ? selected.hosts.join(", ")
    : "";
  $("#config-form").elements.hostnames.required = config.schema_version === 2;
  $("#routing-state").textContent = selected
    ? `${apps.length} applications use exact hostname routing. Unknown hostnames are rejected. Counters and resource limits cover the whole deployment.`
    : "Current routing accepts any hostname for this application. Save explicit hostnames to enable strict routing and add applications.";
  $("#application-filter-options").replaceChildren(
    ...apps.map((app) => {
      const option = document.createElement("option");
      option.value = app.application_id;
      option.label = app.name;
      return option;
    }),
  );
  fillPoolForm(selected);
  const form = $("#config-form");
  for (const [key, value] of Object.entries(application)) {
    const field = form.elements.namedItem(key);
    if (!field) continue;
    if (field.type === "checkbox") field.checked = value;
    else field.value = key === "exclusions" ? (value || []).join(", ") : value;
  }
  dirty = false;
  draftExceptions = structuredClone(application.scoped_exceptions || []);
  $("#change-reason").value = "";
  renderExceptions();
  draftPathRules = structuredClone(application.path_access_rules || []);
  renderPathRules();
  draftStatus();
  $("#exclusion-chips").replaceChildren(
    ...(application.exclusions || []).map((id) => {
      const s = document.createElement("span");
      s.className = "chip";
      s.textContent = "CRS " + id;
      return s;
    }),
  );
  applicationControls();
  permissions();
}
function readForm() {
  const form = $("#config-form"),
    c = { ...editedConfig() };
  for (const key of ["name", "upstream", "mode", "custom_rules"])
    c[key] = form.elements.namedItem(key).value.trim();
  for (const key of [
    "paranoia",
    "inbound_threshold",
    "outbound_threshold",
    "request_limit",
    "response_limit",
  ])
    c[key] = Number(form.elements.namedItem(key).value);
  c.inspect_response = form.elements.inspect_response.checked;
  c.scoped_exceptions = structuredClone(draftExceptions);
  if (draftPathRules.length) c.path_access_rules = structuredClone(draftPathRules);
  else delete c.path_access_rules;
  const ids = form.elements.exclusions.value.trim();
  if (ids && !/^[\d,\s]+$/.test(ids))
    throw new Error(
      "Rule exceptions must contain numeric IDs separated by commas or spaces.",
    );
  c.exclusions = ids
    ? ids
        .split(/[,\s]+/)
        .filter(Boolean)
        .map(Number)
    : [];
  if ($("#pool-enabled").checked) {
    c.upstream_pool = readPoolForm();
    c.upstream = c.upstream_pool.backends[0].url;
  } else delete c.upstream_pool;
  const hosts = hostnames(form.elements.hostnames.value);
  const traffic = Object.fromEntries(
    trafficKeys.map((key) => [
      key,
      Number(form.elements.namedItem("traffic_" + key).value),
    ]),
  );
  const reservationPath = form.elements.body_reservation_path.value.trim();
  const reservationRate = Number(form.elements.body_reservation_rate.value);
  const reservationBurst = Number(form.elements.body_reservation_burst.value);
  if (reservationPath)
    traffic.client_body_reservation = {
      method: form.elements.body_reservation_method.value,
      path: reservationPath,
      kib_per_second: reservationRate,
      burst_kib: reservationBurst,
    };
  if (Object.values(traffic).some((value) => value !== 0))
    c.traffic_controls = traffic;
  else delete c.traffic_controls;
  if (config.schema_version === 1)
    return hosts.length
      ? {
          schema_version: 2,
          revision: config.revision,
          applications: [applicationFromForm(c, hosts)],
        }
      : c;
  return {
    ...config,
    applications: config.applications.map((app) =>
      app.application_id === selectedApplicationID
        ? { ...applicationFromForm(c, hosts), ...(app.policy_packs?.length ? { policy_packs: app.policy_packs } : {}) }
        : app,
    ),
  };
}
$("#config-form").addEventListener("input", (event) => {
  if (event.target.id === "application-selector") return;
  dirty = true;
  draftStatus();
});
$("#application-selector").addEventListener("change", () => {
  if (
    busy ||
    (dirty && !confirm("Discard this application's unsaved changes?"))
  ) {
    $("#application-selector").value = selectedApplicationID;
    return;
  }
  selectedApplicationID = $("#application-selector").value;
  fillForm();
  renderPolicy();
  loadTrafficObservation();
});
$("#new-application").addEventListener("click", () => {
  if (busy) return;
  if (dirty) {
    notice("Save or discard this draft before adding an application.", true);
    return;
  }
  $("#application-create-form").reset();
  clearApplicationCheck();
  $("#application-dialog").showModal();
});
$("#close-application").addEventListener("click", () =>
  $("#application-dialog").close(),
);
function applicationDraft() {
  return {
    revision: config.revision,
    application_id: $("#new-application-id").value.trim(),
    name: $("#new-application-name").value.trim(),
    hosts: hostnames($("#new-application-hosts").value),
    upstream: $("#new-application-upstream").value.trim(),
    reason: $("#new-application-reason").value.trim(),
  };
}
function clearApplicationCheck() {
  $("#application-create-error").textContent = "";
  $("#application-check-result").hidden = true;
}
$("#application-create-form").addEventListener("input", clearApplicationCheck);
$("#validate-application").addEventListener("click", () => {
  if ($("#application-create-form").reportValidity()) saveApplicationDraft(true);
});
$("#application-create-form").addEventListener("submit", (event) => {
  event.preventDefault();
  saveApplicationDraft(false);
});
async function saveApplicationDraft(validateOnly) {
  if (busy) return;
  const draft = applicationDraft();
  clearApplicationCheck();
  lock(true);
  $("#create-application").disabled = true;
  $("#validate-application").disabled = true;
  try {
    if (validateOnly) {
      await api("applications/validate", "POST", draft);
      if (JSON.stringify(applicationDraft()) === JSON.stringify(draft)) {
        const result = $("#application-check-result");
        result.textContent = "Configuration passed. After creating the application, visit its hostname to verify DNS, TLS and the backend response.";
        result.hidden = false;
      }
      return;
    }
    config = await api("applications", "POST", draft);
    selectedApplicationID = draft.application_id;
    fillForm();
    renderPolicy();
    $("#application-dialog").close();
    notice(
      "Application created in detection mode. Review its policy before enabling enforcement.",
    );
  } catch (e) {
    $("#application-create-error").textContent = e.message;
  } finally {
    lock(false);
    $("#create-application").disabled = false;
    $("#validate-application").disabled = false;
  }
}
$("#remove-application").addEventListener("click", () => {
  if (busy) return;
  if (dirty) {
    notice("Save or discard this draft before removing an application.", true);
    return;
  }
  $("#application-remove-description").textContent =
    `Remove ${editedConfig().name}? Its hostnames will be rejected until reassigned.`;
  $("#remove-application-reason").value = "";
  $("#application-remove-error").textContent = "";
  $("#application-remove-dialog").showModal();
});
$("#close-remove-application").addEventListener("click", () =>
  $("#application-remove-dialog").close(),
);
$("#application-remove-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (busy) return;
  const id = selectedApplicationID;
  lock(true);
  $("#delete-application").disabled = true;
  try {
    config = await api(
      `applications/${encodeURIComponent(id)}/delete`,
      "POST",
      {
        revision: config.revision,
        reason: $("#remove-application-reason").value.trim(),
      },
    );
    selectedApplicationID = null;
    fillForm();
    renderPolicy();
    $("#application-remove-dialog").close();
    notice(
      "Application removed as deployment revision " + config.revision + ".",
    );
  } catch (e) {
    $("#application-remove-error").textContent = e.message;
  } finally {
    lock(false);
    $("#delete-application").disabled = false;
  }
});
function lock(value) {
  busy = value;
  ["save", "validate", "discard"].forEach(
    (id) => ($("#" + id).disabled = value),
  );
  $$(
    "#config-form input, #config-form textarea, #config-form select, #config-form button",
  ).forEach((el) => (el.disabled = value));
  if (config) applicationControls();
  permissions();
}

function permissions() {
  $("#identity-label").textContent =
    `${currentUser.username || "Bootstrap"} · ${currentUser.role}`;
  $("#accounts-panel").hidden = currentUser.role !== "administrator" || currentUser.mfa_enrollment_required;
  $("#feedback-panel").hidden = currentUser.role !== "administrator" || !!currentUser.access || currentUser.mfa_enrollment_required;
  $("#open-staged-policy").hidden = !canStagePolicy();
  $("#temporary-blocks-panel").hidden = !canManageTemporaryBlocks();
  $("#password-panel").hidden = currentUser.bootstrap || currentUser.mfa_enrollment_required;
  $("#tokens-panel").hidden = currentUser.role !== "administrator" || currentUser.mfa_enrollment_required;
  $("#mfa-panel").hidden = currentUser.bootstrap;
  $("#mfa-status").textContent = currentUser.mfa_enabled ? "Authenticator MFA is enabled." : "Authenticator MFA is available for this account.";
  $("#mfa-setup").hidden = !!currentUser.mfa_enabled;
  $("#mfa-disable").hidden = !currentUser.mfa_enabled;
  $("#enrollment-required-panel").hidden = !currentUser.mfa_enrollment_required;
  $("#mfa-policy-panel").hidden = currentUser.role !== "administrator" || currentUser.mfa_enrollment_required;
  $("#mfa-policy-stepup").hidden = currentUser.bootstrap;
  $("#passkeys-panel").hidden = currentUser.bootstrap || !authenticationOptions.passkeys;
  $("#oidc-bindings-panel").hidden = currentUser.role !== "administrator" || currentUser.mfa_enrollment_required || !authenticationOptions.oidc;
  if (currentUser.mfa_enrollment_required) {
    $("#connection").textContent = "● Enrollment required";
    $("#side-mode").textContent = "Enrollment-only access";
    $("#last-updated").textContent = "Confirm your authenticator to continue";
  }
  if (!config) return;

  const readOnly = currentUser.role === "viewer";
  $$(
    "#config-form input, #config-form textarea, #config-form select, #config-form button",
  ).forEach((el) => {
    el.disabled = busy || readOnly;
  });
  applicationControls();
  poolControls();
  $("#application-selector").disabled = busy;
  $("#open-traffic-proposal").disabled = busy;
  if (currentUser.access) for (const name of ["upstream", "hostnames"]) $("#config-form").elements.namedItem(name).disabled = true;
  for (const key of trafficKeys)
    $("#config-form").elements.namedItem("traffic_" + key).disabled =
      busy || readOnly || config?.schema_version !== 2;
  for (const id of ["save", "validate"])
    $("#" + id).disabled = busy || readOnly;
  for (const id of ["export-draft", "review-draft"]) {
    $("#" + id).hidden = readOnly || !!currentUser.access;
    $("#" + id).disabled = busy || readOnly || !!currentUser.access;
  }

}

$("#login-method").addEventListener("change", () => {
  const account = $("#login-method").value === "account";
  $("#account-login-fields").hidden = !account;
  $("#token-login-fields").hidden = account;
  $("#token").disabled = account;
  $("#token").required = !account;
  for (const id of ["login-username", "login-password", "login-code"]) {
    $("#" + id).disabled = !account;
    $("#" + id).required = account && id !== "login-code";
  }
});

async function loadAccounts() {
  $("#mfa-policy-form button").disabled = true;
  accountDocument = await api("accounts");
  const selected = $("#account-selector").value;
  const blank = document.createElement("option");
  blank.value = "";
  blank.textContent = "Create account";
  $("#account-selector").replaceChildren(
    blank,
    ...accountDocument.accounts.map((account) => {
      const option = document.createElement("option");
      option.value = account.username;
      option.textContent = `${account.username} · ${account.role}${account.disabled ? " · disabled" : ""}`;
      return option;
    }),
  );
  $("#account-selector").value = accountDocument.accounts.some(
    (account) => account.username === selected,
  )
    ? selected
    : "";
  fillAccount();
  $("#oidc-binding-user").replaceChildren(...accountDocument.accounts.map((account) => { const option=document.createElement("option");option.value=account.username;option.textContent=account.username;return option; }));
  $("#oidc-binding-list").textContent = accountDocument.accounts.filter((account) => account.oidc?.length).map((account) => account.username + " · " + account.oidc.map((binding) => binding.issuer + " / " + binding.subject).join(", ")).join("\n");
  await loadTokens();
  securityPolicyDocument = await api("security-policy");
  $("#require-admin-mfa").checked = securityPolicyDocument.require_admin_mfa;
  $("#mfa-policy-form button").disabled = false;
}
function fillAccount() {
  const account = accountDocument?.accounts.find(
    (account) => account.username === $("#account-selector").value,
  );
  $("#account-username").value = account?.username || "";
  $("#account-username").readOnly = !!account;
  $("#account-role").value = account?.role || "administrator";
  $("#account-disabled").checked = account?.disabled || false;
  $("#account-password").value = "";
  $("#account-password").required = !account;
  $("#account-reason").value = "";
  $("#reset-mfa").hidden = !currentUser.bootstrap || !account?.mfa_enabled;
  $("#reset-passkeys").hidden = !currentUser.bootstrap || !account?.passkey_count;
  $("#account-access-mode").value = account?.access ? "assigned" : "all";
  fillAssignmentOptions("account-applications", config.applications || [], account?.access?.application_ids || []);
  accountAccessControls();
}
let tokenDocument = null, securityPolicyDocument = null;
function fillAssignmentOptions(id, applications, selected) {
  const fieldset = $("#" + id);
  const legend = fieldset.querySelector("legend");
  fieldset.replaceChildren(legend, ...applications.map((application) => {
    const label = document.createElement("label");
    const input = document.createElement("input");
    input.type = "checkbox";
    input.value = application.application_id;
    input.checked = selected.includes(input.value);
    label.append(input, document.createTextNode(" " + application.name + " · " + input.value));
    return label;
  }));
}
function accountAccessControls() {
  const administrator = $("#account-role").value === "administrator";
  const legacy = config?.schema_version !== 2;
  if (administrator || legacy) $("#account-access-mode").value = "all";
  $("#account-access-mode").disabled = administrator || legacy;
  $("#account-applications").hidden = $("#account-access-mode").value !== "assigned";
}
function fillTokenAssignments() {
  const owner = accountDocument?.accounts.find((account) => account.username === $("#automation-owner").value);
  const applications = (config?.applications || []).filter((application) => !owner?.access || owner.access.application_ids.includes(application.application_id));
  const selected = $$("#automation-applications input:checked").map((input) => input.value);
  fillAssignmentOptions("automation-applications", applications, selected);
  $("#automation-applications").hidden = $("#automation-access-mode").value !== "assigned";
  $("#automation-access-mode").disabled = config?.schema_version !== 2;
}
function readAssignment(prefix) {
  if ($("#" + prefix + "-access-mode").value !== "assigned") return null;
  const ids = $$("#" + prefix + "-applications input:checked").map((input) => input.value);
  if (!ids.length) throw new Error("Select at least one assigned application.");
  return { application_ids: ids };
}
$("#account-role").addEventListener("change", accountAccessControls);
$("#account-access-mode").addEventListener("change", accountAccessControls);
$("#automation-access-mode").addEventListener("change", () => { fillTokenAssignments(); automationScopeControls(); });
$("#mfa-policy-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#mfa-policy-form button");
  button.disabled = true;
  $("#mfa-policy-error").textContent = "";
  try {
    await api("security-policy", "POST", {
      revision: securityPolicyDocument.revision,
      require_admin_mfa: $("#require-admin-mfa").checked,
      password: $("#mfa-policy-password").value,
      code: $("#mfa-policy-code").value,
      reason: $("#mfa-policy-reason").value.trim(),
    });
    $("#mfa-policy-password").value = "";
    $("#mfa-policy-code").value = "";
    await loadAccounts();
    notice("Administrator authentication policy saved.");
  } catch (error) { $("#mfa-policy-error").textContent = error.message; }
  finally { button.disabled = false; }
});
function clearSecuritySecrets() {
  for (const id of ["issued-token", "mfa-secret", "mfa-uri"]) $("#" + id).textContent = "";
  for (const id of ["issued-token-panel", "mfa-enrollment", "mfa-enable"]) $("#" + id).hidden = true;
  for (const id of ["login-password", "login-code", "mfa-password", "mfa-code", "current-password", "self-new-password", "password-code", "account-password", "mfa-policy-password", "mfa-policy-code", "passkey-password", "passkey-code"]) $("#" + id).value = "";
}
function renderAuthenticationOptions() {
  $("#passkey-signin").hidden = !authenticationOptions.passkeys;
  $("#oidc-signin").hidden = !authenticationOptions.oidc;
  const wrongOrigin = authenticationOptions.origin && location.origin !== authenticationOptions.origin;
  $("#auth-origin-hint").hidden = !wrongOrigin;
  $("#auth-origin-hint").textContent = wrongOrigin ? "Use " + authenticationOptions.origin + " for configured passkey and SSO sign-in." : "";
}
async function passkeySignIn() {
  if (dirty && !confirm("Verify identity and discard unsaved policy changes?")) return;
  if (!signedIn && $("#login-method").value !== "account") {
    $("#login-method").value = "account";
    $("#login-method").dispatchEvent(new Event("change"));
  }
  const username = signedIn ? currentUser.username : $("#login-username").value.trim();
  if (!username) { $("#login-username").focus(); return; }
  const errorElement = signedIn ? $("#passkey-error") : $("#login-error");
  errorElement.textContent = "";
  try {
    if (!window.PublicKeyCredential?.parseRequestOptionsFromJSON) throw new Error("This browser does not support passkey JSON options.");
    const begin = await api("login/passkey/begin", "POST", {username});
    const credential = await navigator.credentials.get({publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(begin.options.publicKey)});
    await api("login/passkey/finish", "POST", {ceremony_id:begin.ceremony_id,response:credential.toJSON()});
    $("#login-password").value = "";
    $("#passkey-password").value = "";
    $("#passkey-code").value = "";
    await initialize();
  } catch (error) { errorElement.textContent = error.message; }
}
$("#passkey-signin").addEventListener("click", passkeySignIn);
$("#verify-passkey").addEventListener("click", passkeySignIn);
$("#oidc-signin").addEventListener("click", async () => {
  try {
    const result = await api("login/oidc", "POST", {});
    location.assign(result.url);
  } catch (error) { $("#login-error").textContent = error.message; }
});
$("#passkey-enrollment-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#passkey-enrollment-form button");
  button.disabled = true;
  $("#passkey-error").textContent = "";
  try {
    if (!window.PublicKeyCredential?.parseCreationOptionsFromJSON) throw new Error("This browser does not support passkey JSON options.");
    const begin = await api("me/passkeys/begin", "POST", {password:$("#passkey-password").value,code:$("#passkey-code").value});
    const credential = await navigator.credentials.create({publicKey:PublicKeyCredential.parseCreationOptionsFromJSON(begin.options.publicKey)});
    await api("me/passkeys/finish", "POST", {ceremony_id:begin.ceremony_id,name:$("#passkey-name").value.trim(),response:credential.toJSON()});
    showLogin();
  } catch (error) { $("#passkey-error").textContent = error.message; }
  finally { button.disabled = false; }
});
async function loadPasskeys() {
  const result = await api("me/passkeys");
  $("#passkey-list").replaceChildren(...result.items.map((key) => {
    const row = document.createElement("p");
    row.append(document.createTextNode(key.name + " · " + key.rp_id + " · " + new Date(key.created).toLocaleString() + " "));
    const button = document.createElement("button");
    button.type = "button";
    button.className = "secondary";
    button.textContent = "Revoke passkey";
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        await api("me/passkeys/revoke", "POST", {id:key.id,reason:"Self-service passkey revocation"});
        showLogin();
      } catch (error) { $("#passkey-error").textContent = error.message; }
      finally { button.disabled = false; }
    });
    row.append(button);
    return row;
  }));
}
$("#reset-passkeys").addEventListener("click", async () => {
  if (!$("#account-reason").reportValidity()) return;
  try {
    await api("accounts/passkeys-reset", "POST", {revision:accountDocument.revision,username:$("#account-selector").value,reason:$("#account-reason").value.trim()});
    await loadAccounts();
    notice("Passkeys recovered. Administrator MFA policy remains unchanged.");
  } catch (error) { $("#account-error").textContent = error.message; }
});
$("#oidc-binding-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api("accounts/oidc", "POST", {revision:accountDocument.revision,username:$("#oidc-binding-user").value,subject:$("#oidc-binding-subject").value.trim(),remove:$("#oidc-binding-remove").checked,reason:$("#oidc-binding-reason").value.trim()});
    await loadAccounts();
    notice("Organization identity binding saved. Previous sessions for this account are invalid.");
  } catch (error) { $("#oidc-binding-error").textContent = error.message; }
});
async function loadTokens() {
  tokenDocument = await api("tokens");
  const owner = $("#automation-owner").value;
  $("#automation-owner").replaceChildren(...accountDocument.accounts.filter((account) => !account.disabled).map((account) => {
    const option = document.createElement("option");
    option.value = account.username;
    option.textContent = `${account.username} · ${account.role}`;
    return option;
  }));
  if (accountDocument.accounts.some((account) => account.username === owner && !account.disabled)) $("#automation-owner").value = owner;
  const legend = document.createElement("legend");
  legend.textContent = "Permissions across this deployment";
  $("#automation-scopes").replaceChildren(legend, ...tokenDocument.available_scopes.map((scope) => {
    const label = document.createElement("label"), checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.value = scope;
    label.append(checkbox, document.createTextNode(" " + scope));
    return label;
  }));
  fillTokenAssignments();
  automationScopeControls();
  $("#automation-rows").replaceChildren(...(tokenDocument.items || []).map((token) => {
    const row = document.createElement("tr");
    const account = accountDocument.accounts.find((account) => account.username === token.owner);
    const active = account && !account.disabled && account.version === token.owner_version;
    const state = Date.parse(token.expires) <= Date.now() ? "expired" : active ? "active" : "invalidated";
    for (const value of [`${token.name} / ${token.id}`, `${token.owner} · ${state}`, token.scopes.join(", "), new Date(token.expires).toLocaleString()]) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    const cell = document.createElement("td"), button = document.createElement("button");
    button.type = "button";
    button.className = "secondary";
    button.textContent = "Revoke";
    button.addEventListener("click", async () => {
      button.disabled = true;
      try {
        await api(`tokens/${token.id}/revoke`, "POST", { revision: tokenDocument.revision, reason: "Administrator revoked automation credential through console" });
        await loadAccounts();
        notice("Automation token revoked.");
      } catch (error) { $("#automation-error").textContent = error.message; }
      finally { button.disabled = false; }
    });
    cell.append(button);
    row.append(cell);
    return row;
  }));
}
function automationScopeControls() {
  const owner = accountDocument?.accounts.find((account) => account.username === $("#automation-owner").value);
  const role = owner?.role;
  const assigned = owner?.access || $("#automation-access-mode").value === "assigned";
  $$("#automation-scopes input").forEach((input) => {
    input.disabled = (assigned && !["policy:read", "policy:write", "events:read"].includes(input.value)) || !role || (input.value === "certificates:reload" && role !== "administrator") || (input.value === "policy:write" && role === "viewer");
    if (input.disabled) input.checked = false;
  });
}
$("#automation-owner").addEventListener("change", () => { fillTokenAssignments(); automationScopeControls(); });
$("#token-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#token-form button");
  button.disabled = true;
  $("#automation-error").textContent = "";
  $("#issued-token").textContent = "";
  $("#issued-token-panel").hidden = true;
  try {
    const issued = await api("tokens", "POST", {
      revision: tokenDocument.revision, owner: $("#automation-owner").value,
      name: $("#automation-name").value.trim(), lifetime_hours: Number($("#automation-hours").value),
      access: readAssignment("automation"),
      scopes: $$("#automation-scopes input:checked").map((input) => input.value), reason: $("#automation-reason").value.trim(),
    });
    $("#issued-token").textContent = issued.secret;
    $("#issued-token-panel").hidden = false;
    await loadAccounts();
  } catch (error) { $("#automation-error").textContent = error.message; }
  finally { button.disabled = false; }
});
$("#clear-issued-token").addEventListener("click", () => {
  $("#issued-token").textContent = "";
  $("#issued-token-panel").hidden = true;
});
async function manageAuthenticator(operation) {
  if (!$("#mfa-password").reportValidity()) return;
  if (operation !== "setup" && !/^[0-9]{6}$/.test($("#mfa-code").value)) {
    $("#mfa-error").textContent = "Enter a six-digit authenticator code.";
    return;
  }
  $$("#mfa-form button").forEach((button) => { button.disabled = true; });
  $("#mfa-error").textContent = "";
  try {
    const result = await api(`me/mfa/${operation}`, "POST", { password: $("#mfa-password").value, code: $("#mfa-code").value });
    $("#mfa-password").value = "";
    $("#mfa-code").value = "";
    if (operation === "setup") {
      $("#mfa-secret").textContent = result.secret;
      $("#mfa-uri").textContent = result.uri;
      $("#mfa-enrollment").hidden = false;
      $("#mfa-enable").hidden = false;
    } else {
      showLogin();
      $("#login-error").textContent = "Authenticator settings changed. Sign in again with a fresh code when enabled.";
    }
  } catch (error) { $("#mfa-error").textContent = error.message; }
  finally { $$("#mfa-form button").forEach((button) => { button.disabled = false; }); }
}
$("#mfa-setup").addEventListener("click", () => manageAuthenticator("setup"));
$("#mfa-disable").addEventListener("click", () => manageAuthenticator("disable"));
$("#mfa-form").addEventListener("submit", (event) => { event.preventDefault(); manageAuthenticator("enable"); });
$("#reset-mfa").addEventListener("click", async () => {
  if (!$("#account-reason").reportValidity()) return;
  $("#reset-mfa").disabled = true;
  try {
    await api("accounts/mfa-reset", "POST", { revision: accountDocument.revision, username: $("#account-selector").value, reason: $("#account-reason").value.trim() });
    await loadAccounts();
    notice("Authenticator recovered. Previous sessions and automation tokens for this account are invalid.");
  } catch (error) { $("#account-error").textContent = error.message; }
  finally { $("#reset-mfa").disabled = false; }
});
$("#account-selector").addEventListener("change", fillAccount);
$("#account-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#save-account").disabled = true;
  $("#account-error").textContent = "";
  try {
    const username = $("#account-username").value.trim();
    await api("accounts", "POST", {
      revision: accountDocument.revision,
      username,
      role: $("#account-role").value,
      disabled: $("#account-disabled").checked,
      password: $("#account-password").value,
      reason: $("#account-reason").value.trim(),
      update_access: true,
      access: readAssignment("account"),
    });
    $("#account-password").value = "";
    if (!currentUser.bootstrap && username === currentUser.username) {
      showLogin();
      $("#login-error").textContent = "Account updated. Sign in again.";
      return;
    }
    currentUser = await api("me");
    await loadAccounts();
    notice(
      "Account saved. Existing sessions for this account have been revoked.",
    );
  } catch (error) {
    $("#account-error").textContent = error.message;
  } finally {
    $("#save-account").disabled = false;
  }
});
$("#password-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#password-form button");
  button.disabled = true;
  try {
    await api("me/password", "POST", {
      current_password: $("#current-password").value,
      password: $("#self-new-password").value,
      code: $("#password-code").value,
    });
    $("#password-form").reset();
    showLogin();
    $("#login-error").textContent = "Password changed. Sign in again.";
  } catch (error) {
    $("#password-error").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
async function apply(validateOnly) {
  if (busy || !$("#config-form").reportValidity()) return;
  try {
    const c = readForm();
    const reason = $("#change-reason").value.trim();
    if (!validateOnly && !reason) {
      notice("Enter a change reason before applying this policy.", true);
      $("#change-reason").focus();
      return;
    }
    if (
      !validateOnly &&
      editedConfig(c).mode === "disabled" &&
      editedConfig().mode !== "disabled" &&
      !confirm(
        "Disable security rule inspection for this application? Request size limits will still apply.",
      )
    )
      return;
    lock(true);
    notice("Compiling Coraza and the complete CRS policy…");
    const updated = await api(
      validateOnly ? "config/validate" : "config/apply",
      "POST",
      validateOnly ? c : { config: c, reason },
    );
    if (validateOnly)
      notice(
        "Policy compiled successfully. Your changes have not been applied.",
      );
    else {
      config = updated;
      fillForm();
      renderPolicy();
      notice(
        "Policy saved and applied. New requests use revision " +
          config.revision +
          ".",
      );
      await telemetry();
    }
  } catch (e) {
    notice(e.message, true);
  } finally {
    lock(false);
  }
}
$("#config-form").addEventListener("submit", (e) => {
  e.preventDefault();
  apply(false);
});
$("#validate").addEventListener("click", () => apply(true));
$("#export-draft").addEventListener("click", () => {
  if (!config || $("#export-draft").disabled) return;
  try {
    download(`jiro-draft-revision-${config.revision}.json`, readForm());
  } catch (e) {
    notice(e.message, true);
  }
});
function draftPolicyDiff(active, draft, name = "") {
  if (active === draft || name === "revision") return [];
  if (active && draft && typeof active === "object" && typeof draft === "object") {
    if (name === "applications" && Array.isArray(active) && Array.isArray(draft)) {
      const ids = new Set([...active, ...draft].map(app => app.application_id));
      return [...ids].flatMap(id => draftPolicyDiff(
        active.find(app => app.application_id === id),
        draft.find(app => app.application_id === id),
        `applications.${id}`,
      ));
    }
    if (!Array.isArray(active) && !Array.isArray(draft)) {
      const keys = new Set([...Object.keys(active), ...Object.keys(draft)]);
      return [...keys].sort().flatMap(key =>
        draftPolicyDiff(active[key], draft[key], name ? `${name}.${key}` : key),
      );
    }
  }
  const canonical = value => JSON.stringify(value, (_, item) =>
    item && typeof item === "object" && !Array.isArray(item) ?
      Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]])) : item,
  );
  if (canonical(active) === canonical(draft)) return [];
  const format = value => value === undefined ? "Absent" : JSON.stringify(value, null, 2);
  return [`${name}\nActive: ${format(active)}\nDraft: ${format(draft)}`];
}
$("#review-draft").addEventListener("click", () => {
  if (!config || $("#review-draft").disabled) return;
  try {
    setReviewedDraft(readForm());
    $("#docker-discovery-form").reset();
    const discovery = $("#docker-discovery-section");
    discovery.open = false;
    discovery.hidden = !dockerDiscoveryProject || !canStagePolicy() || config.schema_version !== 2;
    $("#docker-discovery-project").textContent = `Choose a recent snapshot from Compose project ${dockerDiscoveryProject} on this Jiro host.`;
    $("#pack-preview-form").reset();
    $("#pack-preview-status").textContent = "";
    $("#pack-preview-summary").hidden = $("#export-pack-draft").hidden = true;
    const section = $("#pack-preview-section");
    section.open = false;
    section.hidden = config.schema_version !== 2;
    if (!section.hidden) {
      const select = $("#pack-application");
      select.replaceChildren(...config.applications.map(app => new Option(app.application_id, app.application_id)));
      select.value = selectedApplicationID || config.applications[0].application_id;
      renderInstalledPolicyPacks();
    }
    $("#draft-review-dialog").showModal();
  } catch (error) {
    notice(error.message, true);
  }
});
function setReviewedDraft(candidate, pack = null, packDraftRecord = 0) {
  activeDraftReview = { candidate, pack, packDraftRecord, request: 0 };
  $("#docker-discovery-status").textContent = $("#pack-preview-status").textContent = "";
  $("#docker-discovery-summary").hidden = $("#export-docker-draft").hidden = true;
  $("#pack-preview-summary").hidden = $("#export-pack-draft").hidden = true;
  $("#draft-review-title").textContent = `Review draft against revision ${config.revision}`;
  $("#draft-policy-diff").textContent = draftPolicyDiff(config, candidate).join("\n\n") || "No policy settings changed.";
  $("#draft-replay-file").value = "";
  $("#draft-review-status").textContent = "";
  $("#draft-replay-results").hidden = true;
  resetStageApproval();
}
$("#docker-discovery-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (!activeDraftReview || !canStagePolicy() || $("#stage-approval-form fieldset").disabled) return;
  const fieldset = event.currentTarget.querySelector("fieldset");
  const status = $("#docker-discovery-status");
  const file = $("#docker-discovery-file").files[0];
  if (!file) return;
  setReviewedDraft(config);
  const review = activeDraftReview;
  const revision = config.revision;
  fieldset.disabled = true;
  status.textContent = "Checking project, routes and policy…";
  try {
    if (file.size > 16384) throw new Error("Choose a Docker discovery snapshot up to 16 KiB.");
    const result = await api("applications/docker/preview", "POST", {revision, snapshot: await file.text()});
    if (activeDraftReview !== review || !$("#draft-review-dialog").open) return;
    setReviewedDraft(result.draft);
    activeDraftReview.docker = result;
    const summary = $("#docker-discovery-summary");
    summary.textContent = [
      ...result.services.map(s => `${s.compose_service} · ${s.container_id.slice(0,12)} · ${s.hostname} → http://127.0.0.1:${s.published_port}`),
      `Snapshot SHA-256 ${result.snapshot_sha256}`,
      `Review expires ${new Date(result.expires_at).toLocaleString()}`,
    ].join("\n");
    summary.hidden = $("#export-docker-draft").hidden = false;
    status.textContent = "Routes are ready for replay. Activation adds them in detection mode.";
  } catch (error) {
    if (activeDraftReview === review) status.textContent = error.message;
  } finally {
    fieldset.disabled = false;
  }
});
$("#export-docker-draft").addEventListener("click", () => {
  if (activeDraftReview?.docker) download("jiro-docker-draft.json", activeDraftReview.candidate);
});
$("#pack-preview-form").addEventListener("submit", async event => {
  event.preventDefault();
  if (!activeDraftReview || !config || config.schema_version !== 2 || $("#stage-approval-form fieldset").disabled) return;
  const fieldset = event.currentTarget.querySelector("fieldset");
  const status = $("#pack-preview-status");
  const summary = $("#pack-preview-summary");
  const exportDraft = $("#export-pack-draft");
  const pack = $("#pack-envelope").files[0];
  const key = $("#pack-trust-key").files[0];
  const revision = config.revision;
  const application = $("#pack-application").value;
  if (!pack || !key) return;
  setReviewedDraft(config);
  const review = activeDraftReview;
  summary.hidden = exportDraft.hidden = true;
  fieldset.disabled = true;
  status.textContent = "Verifying signature and application scope…";
  try {
    if (pack.size > 32768 || key.size > 4096) throw new Error("Choose a pack up to 32 KiB and a public key up to 4 KiB.");
    const trustedKey = (await key.text()).trim();
    if (!trustedKey.startsWith("-----BEGIN PUBLIC KEY-----"))
      throw new Error("Choose an Ed25519 public key PEM.");
    const result = await api("config/pack/preview", "POST", {
      revision, application, pack: await pack.text(), trusted_key: trustedKey,
    });
    if (activeDraftReview !== review || !$("#draft-review-dialog").open) return;
    setReviewedDraft(result.draft, result.pack, result.pack_draft_record);
    const manifest = result.pack.manifest;
    summary.textContent = [
      `${manifest.id} · version ${manifest.version} · application ${manifest.application}`,
      manifest.summary,
      `Permissions ${manifest.permissions.join(", ")}`,
      `Coraza ${manifest.requires.engine} · CRS ${manifest.requires.crs_version}`,
      `CRS SHA-256 ${manifest.requires.crs_sha256}`,
      `Signer SHA-256 ${result.pack.signer_sha256}`,
      `Pack SHA-256 ${result.pack.pack_sha256}`,
      "Path rules use Jiro’s canonical path checks. Include normal storefront paths in replay.",
    ].join("\n");
    summary.hidden = exportDraft.hidden = false;
    status.textContent = `Signature matched the selected key. Review the ${result.operation} draft in offline replay before approval.`;
  } catch (error) {
    if (activeDraftReview === review) status.textContent = error.message;
  } finally {
    fieldset.disabled = false;
  }
});
function renderInstalledPolicyPacks() {
  const inventory = $("#installed-policy-packs");
  const rows = config.applications.flatMap(app => (app.policy_packs || []).map(pack => {
    const row = document.createElement("div");
    const label = document.createElement("p");
    label.textContent = `${app.application_id} · ${pack.manifest.id} · v${pack.manifest.version} · ${pack.enabled ? "Enabled" : "Disabled"}`;
    label.title = `Signer SHA-256 ${pack.signer_sha256}`;
    row.append(label);
    if (pack.enabled) {
      const disable = document.createElement("button");
      disable.type = "button";
      disable.className = "secondary";
      disable.textContent = "Review disable";
      disable.addEventListener("click", () => reviewPolicyPackDisable(app.application_id, pack, disable));
      row.append(disable);
    }
    return row;
  }));
  if (!rows.length) inventory.textContent = "No packs installed in the active revision.";
  else inventory.replaceChildren(...rows);
}
async function reviewPolicyPackDisable(application, pack, button) {
  const status = $("#pack-preview-status");
  const summary = $("#pack-preview-summary");
  const exportDraft = $("#export-pack-draft");
  const approval = $("#stage-approval-form fieldset");
  if (!activeDraftReview || approval.disabled || $("#pack-preview-form fieldset").disabled) return;
  setReviewedDraft(config);
  const review = activeDraftReview;
  summary.hidden = exportDraft.hidden = true;
  button.disabled = true;
  status.textContent = "Preparing a disable draft…";
  try {
    const result = await api("config/pack/disable", "POST", {
      revision: config.revision, application, id: pack.manifest.id,
    });
    if (activeDraftReview !== review || !$("#draft-review-dialog").open) return;
    setReviewedDraft(result.draft, pack, result.pack_draft_record);
    summary.textContent = `Disable ${pack.manifest.id} v${pack.manifest.version} on ${application}. The pack’s rules will stop applying after activation.`;
    summary.hidden = exportDraft.hidden = false;
    status.textContent = "Download the disable draft and replay it before approval.";
  } catch (error) {
    if (activeDraftReview === review) status.textContent = error.message;
  } finally {
    button.disabled = false;
  }
}
$("#export-pack-draft").addEventListener("click", () => {
  if (activeDraftReview?.pack) {
    download(`jiro-pack-draft-revision-${activeDraftReview.candidate.revision}.json`, activeDraftReview.candidate);
  }
});
$("#close-draft-review").addEventListener("click", () => $("#draft-review-dialog").close());
$("#draft-review-dialog").addEventListener("close", () => { activeDraftReview = null; });
$("#draft-replay-file").addEventListener("change", async (event) => {
  const review = activeDraftReview;
  if (!review) return;
  const request = ++review.request;
  const current = () => activeDraftReview === review && review.request === request && $("#draft-review-dialog").open;
  const file = event.target.files[0];
  const status = $("#draft-review-status");
  const results = $("#draft-replay-results");
  status.textContent = "";
  results.hidden = true;
  review.approval = null;
  resetStageApproval();
  if (!file) return;
  try {
    if (file.size > 1048576) throw new Error("Choose a replay report of 1 MiB or less.");
    const bytes = await file.arrayBuffer();
    const document = JSON.parse(new TextDecoder().decode(bytes));
    const report = document?.result;
    if (document?.operation !== "policy-replay" || document.ok !== true ||
        !Array.isArray(report?.results) || report.results.length < 1 || report.results.length > 64 ||
        !Array.isArray(report.coverage_gaps)) {
      throw new Error("Choose a completed waf-admin policy-replay report.");
    }
    const baseline = report.baseline_accuracy;
    const candidate = report.candidate_accuracy;
    const accuracy = [baseline, candidate];
    const fields = ["correct", "false_refusals", "false_permits", "inconclusive"];
    if (accuracy.some(value => fields.some(key => !Number.isInteger(value?.[key]) || value[key] < 0 || value[key] > 64))) {
      throw new Error("Replay report counts are invalid.");
    }
    const binding = Object.fromEntries(
      ["baseline_policy", "candidate_policy", "engine", "crs_version", "crs_sha256", "corpus_sha256"]
        .map(key => [key, report[key]]),
    );
    if (!current()) return;
    status.textContent = "Checking policy and engine fingerprints…";
    await api("config/review", "POST", { config: review.candidate, binding });
    if (!current()) return;
    const summary = (label, value) => `${label}: ${value.correct} correct, ${value.false_refusals} false refusals, ${value.false_permits} false permits, ${value.inconclusive} inconclusive`;
    const decision = value => {
      const rules = (Array.isArray(value?.matched_rules) ? value.matched_rules : []).slice(0, 24)
        .map(rule => rule?.id).filter(Number.isInteger);
      return [value?.action, value?.status, value?.status_source,
        value?.interrupting_rule && `interrupted by rule ${value.interrupting_rule}`,
        value?.access_rule && `path rule ${value.access_rule}`,
        rules.length && `matches ${rules.join(", ")}`,
        value?.reason].filter(Boolean).join(" · ");
    };
    const changed = report.results.filter(row => row?.changed === true);
    results.textContent = [
      summary("Baseline", baseline),
      summary("Draft", candidate),
      `${changed.length} changed of ${report.results.length} replayed fixtures`,
      `Corpus SHA-256: ${binding.corpus_sha256}`,
      ...report.results.filter(row => row && typeof row.id === "string").map(row =>
        `\n${row.id} · ${row.changed ? "changed" : "unchanged"} · expected ${row.expected || "unlabeled"}\n${decision(row.baseline)} → ${decision(row.candidate)}`),
      "\nCoverage gaps",
      ...report.coverage_gaps.filter(item => typeof item === "string").slice(0, 8),
    ].join("\n");
    results.hidden = false;
    status.textContent = "Policy and engine fingerprints match this draft. Replay results are from the attached local report.";
    if (canStagePolicy()) {
      try {
        const [hash, view] = await Promise.all([
          crypto.subtle.digest("SHA-256", bytes),
          api("config/stage"),
        ]);
        if (!current()) return;
        review.approval = {
          binding,
          report_sha256: [...new Uint8Array(hash)].map(value => value.toString(16).padStart(2, "0")).join(""),
          expected_stage_id: view.stage?.id || "",
        };
        $("#stage-approval-note").textContent = view.stage ?
          "Approving replaces the currently staged policy." : "Approval saves the draft for later activation.";
        if (review.pack) $("#stage-approval-reason").value = `Pack SHA-256 ${review.pack.pack_sha256} · `;
        if (review.docker) $("#stage-approval-reason").value = `Docker snapshot SHA-256 ${review.docker.snapshot_sha256} · `;
        $("#stage-approval-form").hidden = false;
      } catch (error) {
        if (current()) $("#stage-approval-status").textContent = error.message;
      }
    }
  } catch (error) {
    if (current()) status.textContent = error.message;
  }
});
function canStagePolicy() {
  return currentUser.role === "administrator" && !currentUser.bootstrap &&
    !currentUser.access && !currentUser.mfa_enrollment_required;
}
function resetStageApproval() {
  const form = $("#stage-approval-form");
  form.reset();
  form.hidden = true;
  $("#stage-approval-status").textContent = "";
  $("#review-open-stage").hidden = true;
}
$("#stage-approval-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const review = activeDraftReview;
  if (!canStagePolicy() || !review?.approval) return;
  const fieldset = event.currentTarget.querySelector("fieldset");
  const status = $("#stage-approval-status");
  fieldset.disabled = true;
  try {
    await api("config/stage", "POST", {
      ...review.approval,
      config: review.candidate,
      ...(review.packDraftRecord ? { pack_draft_record: review.packDraftRecord } : {}),
      ...(review.docker ? { docker_draft_record: review.docker.docker_draft_record } : {}),
      approved: $("#stage-approval-confirm").checked,
      approval_reason: $("#stage-approval-reason").value.trim(),
    });
    if (activeDraftReview !== review) return;
    review.approval = null;
    $("#stage-approval-form").hidden = true;
    $("#review-open-stage").hidden = false;
    status.textContent = "Approved and staged. The active policy is unchanged.";
  } catch (error) {
    if (activeDraftReview === review) status.textContent = error.message;
  } finally {
    fieldset.disabled = false;
  }
});
async function showStagedPolicy() {
  if (!canStagePolicy() || busy || $("#staged-policy-dialog").open) return;
  stagedPolicyView = null;
  const status = $("#staged-policy-status");
  const summary = $("#staged-policy-summary");
  const diff = $("#staged-policy-diff");
  const form = $("#activate-stage-form");
  form.reset();
  form.hidden = summary.hidden = diff.hidden = $("#stage-previous-revision").hidden = true;
  status.textContent = "Loading staged policy…";
  const dialog = $("#staged-policy-dialog");
  dialog.showModal();
  try {
    const [view, baseline] = await Promise.all([api("config/stage"), api("config")]);
    if (!dialog.open) return;
    const stage = view.stage;
    if (!stage) {
      status.textContent = "No policy is staged.";
      return;
    }
    stagedPolicyView = view;
    const ready = view.ready && baseline.revision === stage.binding.baseline_policy.revision;
    status.textContent = ready ? "Approved and ready for activation." : view.message || "The active revision changed.";
    summary.textContent = [
      `Approved by ${stage.approver} · ${new Date(stage.approved_at).toLocaleString()}`,
      stage.approval_reason,
      `Base revision ${stage.binding.baseline_policy.revision}`,
      `Replay report SHA-256 ${stage.report_sha256}`,
    ].join("\n");
    summary.hidden = false;
    if (ready) {
      diff.textContent = draftPolicyDiff(baseline, stage.config).join("\n\n");
      diff.hidden = form.hidden = false;
    }
  } catch (error) {
    status.textContent = error.message;
  }
}
$("#open-staged-policy").addEventListener("click", showStagedPolicy);
$("#review-open-stage").addEventListener("click", () => {
  $("#draft-review-dialog").close();
  showStagedPolicy();
});
$("#close-staged-policy").addEventListener("click", () => $("#staged-policy-dialog").close());
$("#activate-stage-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const stage = stagedPolicyView?.stage;
  if (!stage || !canStagePolicy() || busy) return;
  const form = event.currentTarget;
  const fieldset = form.querySelector("fieldset");
  const status = $("#staged-policy-status");
  try {
    if (dirty && draftPolicyDiff(readForm(), stage.config).length &&
        !confirm("Activate this staged policy and discard your other unsaved changes?")) return;
    lock(true);
    fieldset.disabled = true;
    config = await api("config/stage/activate", "POST", {
      stage_id: stage.id,
      activate: $("#stage-activation-confirm").checked,
      reason: $("#stage-activation-reason").value.trim(),
    });
    fillForm();
    renderPolicy();
    form.hidden = true;
    status.textContent = `Revision ${config.revision} is active.`;
    const previous = $("#stage-previous-revision");
    previous.hidden = false;
    previous.onclick = () => {
      $("#staged-policy-dialog").close();
      compareRevision(stage.binding.baseline_policy.revision).catch(error => notice(error.message, true));
    };
  } catch (error) {
    status.textContent = error.message;
  } finally {
    fieldset.disabled = false;
    lock(false);
  }
});
$("#discard").addEventListener("click", async () => {
  if (
    dirty &&
    !confirm(
      "Discard unsaved policy changes and reload the active configuration?",
    )
  )
    return;
  try {
    config = await api("config");
    fillForm();
    renderPolicy();
    notice("Active configuration reloaded.");
  } catch (e) {
    notice(e.message, true);
  }
});
function renderPolicy() {
  if (!config) return;
  const application = editedConfig();
  const mode = application.mode;
  $("#side-mode").textContent = application.name + " · " + mode;
  $("#protection-title").textContent =
    mode === "enforcing"
      ? "Your application is in enforcing mode"
      : mode === "detection"
        ? "Your application is in detection mode"
        : "Security rule inspection is disabled";
  $("#protection-description").textContent =
    mode === "enforcing"
      ? "Every request is inspected by Coraza and the OWASP Core Rule Set."
      : mode === "detection"
        ? "Rules are evaluated and logged. Rule matches do not block traffic."
        : "Requests pass to the upstream without Coraza rule inspection.";
  $("#policy-badge").textContent = mode.toUpperCase();
  $("#posture-paranoia").textContent = "Level " + application.paranoia;
  $("#posture-response").textContent = application.inspect_response
    ? "Enabled"
    : "Off";
  $("#posture-exclusions").textContent = application.exclusions?.length || 0;
  $("#posture-revision").textContent = config.revision;
}
function chart(series) {
  const peak = Math.max(1, ...series.map((b) => b.requests));
  const points = (key) =>
    series
      .map(
        (b, i) =>
          `${i === 0 ? "M" : "L"}${((i * 800) / 59).toFixed(1)},${(185 - (b[key] * 160) / peak).toFixed(1)}`,
      )
      .join(" ");
  const line = points("requests");
  $("#chart-line").setAttribute("d", line);
  $("#chart-area").setAttribute("d", line + " L800,185 L0,185 Z");
  $("#chart-blocked").setAttribute("d", points("blocked"));
  $("#chart-peak").textContent =
    "Peak: " + Math.max(0, ...series.map((b) => b.requests)) + " / min";
}
function eventRuleSummary(event) {
  return event.matches?.[0]?.id || event.access_rule_id || (event.truncated ? "Unavailable" : "No rule match");
}
function eventValue(value, fallback = "Unavailable") {
  return value === "*" ? "Multiple values" : value || fallback;
}
function rateCauseLabel(key) {
  const labels = {
    application_requests: "Application request limit",
    client_requests: "Client request limit",
    client_body_bytes: "Client body-byte limit",
    client_tracking_capacity: "Client tracking capacity",
  };
  return key.split("+").map((cause) => labels[cause] || "Unknown cause").join(" + ");
}
function rateLimitBreakdown(event) {
  const groups = Object.entries(event.rate_limit_breakdown || {}).sort();
  return groups.map(([key, count]) => {
    return rateCauseLabel(key) + " × " + count.toLocaleString();
  }).join(" · ") || "Unavailable for this event";
}
function canManageTemporaryBlocks() {
  return currentUser.role === "administrator" && !currentUser.mfa_enrollment_required && !currentUser.access;
}

let temporaryBlockEvent;
function prepareTemporaryBlock(event) {
  const form = $("#temporary-block-form");
  temporaryBlockEvent = event;
  form.reset();
  form.querySelector("fieldset").disabled = false;
  $("#temporary-block-result").textContent = "";
  form.hidden = !canManageTemporaryBlocks() || !event.client_ip_verified ||
    !Number.isSafeInteger(event.sequence) || event.sequence < 1 || event.aggregated ||
    event.policy_revision !== config?.revision || event.temporary_block_id ||
    !["blocked", "detected"].includes(event.action) ||
    !(event.matches?.length || event.access_rule_action === "deny_log") ||
    Date.now() - Date.parse(event.time) >= 3600000;
  $("#temporary-block-scope").textContent = event.application_id + " · " + event.ip;
}

async function refreshTemporaryBlocks() {
  if (!canManageTemporaryBlocks() || !$("#temporary-blocks-panel").open) return;
  const status = $("#temporary-blocks-status");
  const list = $("#temporary-block-list");
  try {
    const blocks = await api("temporary-blocks");
    list.replaceChildren(...blocks.map((block) => {
      const form = document.createElement("form");
      form.className = "exception-card";
      const scope = document.createElement("strong");
      scope.textContent = block.application_id + " · " + block.ip;
      const details = document.createElement("p");
      details.textContent = "Expires " + new Date(block.expires_at).toLocaleString() +
        " · Trigger " + block.trigger_id + " · " + block.reason;
      const label = document.createElement("label");
      label.textContent = "Release reason";
      const reason = document.createElement("input");
      reason.required = true;
      reason.maxLength = 60;
      label.append(reason);
      const release = document.createElement("button");
      release.className = "secondary";
      release.type = "submit";
      release.textContent = "Release block";
      form.append(scope, details, label, release);
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        release.disabled = true;
        try {
          await api("temporary-blocks/release", "POST", {
            id: block.id, application_id: block.application_id, reason: reason.value.trim(),
          });
          await refreshTemporaryBlocks();
          status.textContent = "Temporary block released.";
        } catch (error) {
          status.textContent = error.message;
          release.disabled = false;
        }
      });
      return form;
    }));
    status.textContent = blocks.length ? "" : "No active temporary blocks.";
  } catch (error) {
    status.textContent = error.message;
  }
}

$("#temporary-blocks-panel").addEventListener("toggle", refreshTemporaryBlocks);
$("#refresh-temporary-blocks").addEventListener("click", refreshTemporaryBlocks);
$("#temporary-block-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const fieldset = event.currentTarget.querySelector("fieldset");
  const trigger = temporaryBlockEvent;
  const status = $("#temporary-block-result");
  const request = {
    application_id: trigger.application_id, trigger_sequence: trigger.sequence,
    minutes: Number($("#temporary-block-minutes").value),
    reason: $("#temporary-block-reason").value.trim(),
    confirm_shared_ip: $("#temporary-block-shared").checked,
  };
  fieldset.disabled = true;
  try {
    const block = await api("temporary-blocks/create", "POST", request);
    if (temporaryBlockEvent === trigger)
      status.textContent = "Client blocked until " + new Date(block.expires_at).toLocaleString() + ".";
    await refreshTemporaryBlocks();
  } catch (error) {
    if (temporaryBlockEvent === trigger) {
      status.textContent = error.message;
      fieldset.disabled = false;
    }
  }
});

function showEventDetails(event) {
  const timestamp = (value) => new Date(value).toLocaleString([], { timeZoneName: "short" });
  const statusSource = {
    gateway: "Jiro",
    upstream: "Upstream response",
    internal: "Internal outcome",
  }[event.status_source] || "source unavailable";
  const fields = [
    ["Event ID", event.id],
    ["First observed", timestamp(event.time)],
    ["Application", eventValue(event.application_id, "Unassigned")],
    ["Hostname / authority", eventValue(event.host)],
    ["HTTP method", eventValue(event.method)],
    ["Request path", eventValue(event.path)],
    ["Client IP", eventValue(event.ip)],
    ["Proxy peer IP", eventValue(event.peer_ip)],
    ["Listener destination IP", eventValue(event.destination_ip)],
    ["Action", event.action.replaceAll("_", " ")],
    ["Reason", eventValue(event.reason)],
    ["Status", event.status ? event.status + " · " + statusSource : "Unavailable"],
    ["Policy revision", eventValue(event.policy_revision)],
    ["Upstream attempt", event.upstream_attempted ? "Attempted" : "None recorded"],
    ["Selected backend", eventValue(event.upstream_backend)],
  ];
  if (event.action === "rate_limited")
    fields.push(["Rate-limit causes", rateLimitBreakdown(event)]);
  if (event.reputation) fields.push(
    ["Reputation source", event.reputation.source],
    ["Decision origin", event.reputation.origin],
    ["Feed decision ID", event.reputation.decision_id],
    ["Decision expires", timestamp(event.reputation.expires_at)],
  );
  if (event.access_rule_id) {
    fields.push(["Path access rule", event.access_rule_id], [
      "Path access decision", event.access_rule_action === "deny_log" ? "Deny and log" : "Allow and log",
    ]);
  }
  if (event.temporary_block_id) fields.push(
    ["Temporary block", event.temporary_block_id], ["Trigger event", event.temporary_block_trigger],
  );
  if (event.upstream_error_class) fields.push(["Upstream error", event.upstream_error_class]);
  if (event.delivery_incomplete) fields.push(["Delivery", "Incomplete"]);
  if (event.aggregated) {
    fields.push(["Occurrences", (event.occurrences || 1) + " in this summary"]);
    if (event.last_seen) fields.push(["Last observed", timestamp(event.last_seen)]);
  } else if (event.duration_ms > 0) {
    fields.push(["Latency", event.duration_ms.toLocaleString() + " ms"]);
  }
  if (event.truncated) fields.push(["Detail retention", "Some fields were truncated"]);
  $("#event-detail").replaceChildren(...fields.flatMap(([label, value]) => {
    const term = document.createElement("dt");
    const description = document.createElement("dd");
    term.textContent = label;
    description.textContent = value;
    return [term, description];
  }));
  const matches = (event.matches || []).map((match) => {
    const item = document.createElement("li");
    item.textContent = [match.id, match.message, match.phase ? "Phase " + match.phase : "",
      match.targets?.join(", ")].filter(Boolean).join(" · ");
    return item;
  });
  $("#event-no-rule").hidden = matches.length > 0;
  $("#event-no-rule").textContent = event.truncated ? "Rule details unavailable" : "No rule match";
  $("#event-matches").replaceChildren(...matches);
  prepareEventDraft(event);
  prepareTemporaryBlock(event);
  $("#event-dialog").showModal();
}
function prepareEventDraft(event) {
  const controls = $("#event-draft-controls");
  const select = $("#event-draft-target");
  const button = $("#draft-from-event");
  const status = $("#event-draft-status");
  controls.hidden = true;
  status.textContent = "";
  select.replaceChildren();
  button.onclick = null;
  if (!config || currentUser.role === "viewer" || currentUser.mfa_enrollment_required ||
      event.aggregated || !["blocked", "detected"].includes(event.action) ||
      !/^[A-Za-z0-9_.-]{1,100}$/.test(event.id) ||
      !["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(event.method)) return;
  let decodedPath;
  try {
    decodedPath = decodeURIComponent(event.path);
  } catch {
    return;
  }
  if (!/^\/[A-Za-z0-9/_.~-]{0,511}$/.test(decodedPath)) return;
  const appIDs = config.schema_version === 2 ? config.applications.map(app => app.application_id) : [config.application_id];
  if (!appIDs.includes(event.application_id)) return;
  const targets = [];
  const seen = new Set();
  for (const match of event.matches || []) {
    if (!Number.isInteger(match.id) || match.id < 913000 || match.id >= 949000 || match.phase !== 2) continue;
    const parsed = (match.targets || []).map(target => /^(ARGS_GET|ARGS_POST|ARGS):([A-Za-z0-9_.-]{1,128})$/.exec(target)).filter(Boolean);
    for (const [, source, parameter] of parsed) {
      if (source === "ARGS" && parsed.some(target => target[2] === parameter && target[1] !== "ARGS")) continue;
      const key = `${match.id}:${source}:${parameter}`;
      if (seen.has(key)) continue;
      seen.add(key);
      targets.push({ rule: match.id, collection: source === "ARGS" ? "" : source, parameter });
      select.add(new Option(`${match.id} · ${source === "ARGS" ? "Source unspecified" : source} · ${parameter}`, String(targets.length - 1)));
    }
  }
  if (!targets.length) return;
  controls.hidden = false;
  button.disabled = false;
  const startDraft = async () => {
    if (busy || currentUser.role === "viewer") return;
    const activeConfig = config;
    const target = targets[Number(select.value)];
    if (event.policy_revision !== activeConfig.revision) {
      status.textContent = "This event belongs to an earlier policy revision. Reproduce the legitimate workflow under the active revision.";
      return;
    }
    if (dirty && editedConfig().application_id !== event.application_id) {
      status.textContent = "Save or discard the draft for your current application before switching.";
      return;
    }
    button.disabled = true;
    try {
      const live = await api("config");
      if (config !== activeConfig || live.revision !== activeConfig.revision || busy ||
          (dirty && editedConfig().application_id !== event.application_id)) {
        throw new Error("The policy or active draft changed. Reload before starting an event draft.");
      }
      if (!$("#event-dialog").open || button.onclick !== startDraft) return;
      if (editedConfig().application_id !== event.application_id) {
        selectedApplicationID = event.application_id;
        fillForm();
        renderPolicy();
      }
      $("#event-dialog").close();
      if (location.hash !== "#rules") location.hash = "rules";
      openException(-1, { ...target, id: event.id, revision: event.policy_revision, method: event.method, path: decodedPath });
    } catch (error) {
      if (button.onclick === startDraft) status.textContent = error.message;
    } finally {
      if (button.onclick === startDraft) button.disabled = false;
    }
  };
  button.onclick = startDraft;
}
function eventRows(target, items) {
  const rows = items.map((event) => {
    const tr = document.createElement("tr");
    tr.className = "event-row";
    tr.tabIndex = 0;
    tr.setAttribute("aria-label", "View event " + event.id);
    const time = new Date(event.time).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    const cells = [
      time,
      event.action +
        (event.aggregated
          ? ` × ${(event.occurrences || 1).toLocaleString()}`
          : ""),
      eventValue(event.ip),
      `${eventValue(event.application_id, "Unassigned")} · ${eventValue(event.method)} ${eventValue(event.path)}`,
      eventValue(event.status) + (event.delivery_incomplete ? " · incomplete" : ""),
      eventRuleSummary(event),
    ];
    for (let i = 0; i < cells.length; i++) {
      const td = document.createElement("td");
      if (i === 1) {
        const b = document.createElement("span");
        b.className =
          "badge " +
          (["blocked", "detected", "error"].includes(event.action)
            ? event.action
            : "");
        b.textContent = String(cells[i]).toUpperCase();
        td.append(b);
      } else td.textContent = cells[i];
      if (i === 3) {
        td.className = "request-cell";
        td.title = String(cells[i]);
      }
      tr.append(td);
    }
    const open = () => showEventDetails(event);
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (e) => {
      if (e.key === "Enter") open();
    });
    return tr;
  });
  if (!rows.length) {
    const tr = document.createElement("tr"),
      td = document.createElement("td");
    td.colSpan = 6;
    td.className = "empty";
    td.textContent =
      "No matching security events. Requests that pass without rule matches are counted in traffic totals.";
    tr.append(td);
    rows.push(tr);
  }
  $(target).replaceChildren(...rows);
}
function renderRecentEvents() {
  eventRows("#recent-events", events.slice(0, 5));
  $("#event-count").textContent = events.length;
}
async function loadStoredEvents(append = false) {
  if (append && !nextBefore) return;
  clearTimeout(eventSearchTimer);
  const generation = ++eventQueryGeneration;
  const action = $("#event-action").value;
  const query = new URLSearchParams({
    limit: "100",
    q: $("#event-search").value,
    action,
    application: $("#event-application").value.trim() || (currentUser.access ? selectedApplicationID : ""),
  });
  for (const [name, value] of Object.entries(advancedEventFilters)) {
    query.set(name, name === "from" || name === "until" ? new Date(value).toISOString() : value);
  }
  const extraFilters = Object.keys(advancedEventFilters).length;
  $("#event-active-filters").textContent = extraFilters ? " · " + extraFilters + " applied" : "";
  if (!append && !document.querySelector('[data-page="events"]').hidden) notice("");
  if (append && nextBefore) query.set("before", nextBefore);
  if (!append) {
    storedEvents = [];
    nextBefore = 0;
    $("#all-events").replaceChildren();
    $("#filtered-count").textContent = "Loading events…";
    $("#export-events").disabled = true;
    $("#more-events").hidden = true;
  }
  $("#clear-event-action").hidden = !action;
  let page;
  try {
    page = await api("events/search?" + query);
  } catch (error) {
    if (generation !== eventQueryGeneration) return;
    if (!append) $("#filtered-count").textContent = "Events could not be loaded";
    throw error;
  }
  if (generation !== eventQueryGeneration) return;
  storedEvents = append ? storedEvents.concat(page.items) : page.items;
  nextBefore = page.next_before || 0;
  $("#more-events").hidden = !page.has_more;
  $("#export-events").disabled = false;
  eventRows("#all-events", storedEvents);
  $("#filtered-count").textContent = storedEvents.length + " loaded events";
}
function eventFilterOwner() {
  return currentUser.bootstrap ? "bootstrap" : "account:" + currentUser.username;
}
function applyAdvancedEventFilters(values) {
  advancedEventFilters = values;
  history.replaceState({
    ...history.state,
    advancedEventFilters: { owner: eventFilterOwner(), values },
  }, "");
  loadStoredEvents().catch((e) => notice(e.message, true));
}
$("#event-filters").addEventListener("submit", (event) => {
  event.preventDefault();
  const values = Object.fromEntries(
    [...new FormData(event.currentTarget)]
      .map(([name, value]) => [name, value.trim()])
      .filter(([, value]) => value),
  );
  applyAdvancedEventFilters(values);
});
$("#event-filters").addEventListener("reset", () => applyAdvancedEventFilters({}));
$("#event-search").addEventListener("input", () => {
  ++eventQueryGeneration;
  nextBefore = 0;
  $("#more-events").hidden = true;
  $("#export-events").disabled = true;
  clearTimeout(eventSearchTimer);
  eventSearchTimer = setTimeout(
    () => loadStoredEvents().catch((e) => notice(e.message, true)),
    250,
  );
});
function changeEventAction() {
  const action = $("#event-action").value;
  const fragment = action ? "#events?" + new URLSearchParams({ action }) : "#events";
  history.replaceState(history.state, "", fragment);
  loadStoredEvents().catch((e) => notice(e.message, true));
}
$("#event-action").addEventListener("change", changeEventAction);
$("#clear-event-action").addEventListener("click", () => {
  $("#event-action").value = "";
  $("#event-action").focus();
  changeEventAction();
});
$("#event-application").addEventListener("change", () =>
  loadStoredEvents().catch((e) => notice(e.message, true)),
);
$("#more-events").addEventListener("click", async () => {
  $("#more-events").disabled = true;
  try {
    await loadStoredEvents(true);
  } catch (e) {
    notice(e.message, true);
  } finally {
    $("#more-events").disabled = false;
  }
});
$("#close-dialog").addEventListener("click", () => $("#event-dialog").close());
function certificateExpiry(certificate) {
  if (!certificate?.enabled) return null;
  const date = new Date(certificate.chain_not_after);
  if (!Number.isFinite(date.getTime())) return null;
  const remaining = date.getTime() - Date.now();
  const days = Math.floor(remaining / 86400000);
  const countdown = remaining <= 0 ? "Expired" : days === 0 ? "Expires today" :
    `Expires in ${days} ${days === 1 ? "day" : "days"}`;
  return { date, countdown };
}
function renderCertificates(status) {
  const listeners = [
    ["Frontend", status.certificate, "#certificate-health", "#certificate-expiry"],
    ["Management", status.administration_certificate, "#management-certificate-health", "#management-certificate-expiry"],
  ];
  const overview = [];
  for (const [name, certificate, health, expiry] of listeners) {
    const validity = certificateExpiry(certificate);
    $(health).textContent = !certificate?.enabled ? "TLS is not configured" :
      [certificate.last_error ? "Reload requires attention" : certificate.healthy ? "Healthy" : "Expiry warning",
       certificate.last_error].filter(Boolean).join(" · ");
    $(health).classList.toggle("error", !!certificate?.enabled && !certificate.healthy);
    $(expiry).textContent = validity ? `${validity.countdown} · ${validity.date.toLocaleString()}` : "—";
    if (validity) overview.push(`${name} ${validity.countdown.toLowerCase()} · ${validity.date.toLocaleDateString()}`);
  }
  $("#overview-certificate").hidden = overview.length === 0;
  $("#overview-certificate-expiry").textContent = overview.join(" · ");
  $("#reload-certificate").disabled = !status.certificate?.enabled || currentUser.role !== "administrator";
  renderCertificateRenewal(status.certificate_renewal);
}
function renderCertificateRenewal(renewal) {
  const button = $("#renew-certificate");
  button.hidden = !renewal?.enabled || currentUser.role !== "administrator";
  button.disabled = button.hidden || renewal.state === "checking";
  $("#certificate-renewal-checked").textContent = renewal?.checked_at ?
    new Date(renewal.checked_at).toLocaleString() : "—";
  $("#certificate-renewal-result").textContent = {
    checking: "Checking with Certbot…",
    not_due: "The active frontend certificate is current. Renewal is not due.",
    renewed: "Renewed. Jiro is serving the new frontend certificate.",
    activated: "Jiro is now serving the certificate already issued by Certbot.",
    unavailable: "The local Certbot renewal service is unavailable.",
    failed: "The renewal check failed. Review the Certbot service logs.",
    activation_failed: "Jiro could not verify activation. Review the certificate status and logs.",
    audit_failed: "The renewal outcome could not be recorded. Check the active certificate and audit health.",
  }[renewal?.state] || "";
}
async function telemetry() {
  const identityNow = await api("me");
  if (!!identityNow.mfa_enrollment_required !== !!currentUser.mfa_enrollment_required) { await initialize(); return; }
  currentUser = identityNow;
  if (currentUser.mfa_enrollment_required) return;
  loadTrafficObservation();
  if (currentUser.access) {
    renderCertificates({});
    $("#side-mode").textContent = "Assigned application access";
    events = await api("events?application=" + encodeURIComponent(selectedApplicationID));
    renderUpstreams(await api("upstreams"));
    renderRecentEvents();
    $("#connection").textContent = "● Connected";
    $("#last-updated").textContent = "Updated " + new Date().toLocaleTimeString();
    return;
  }
  const [status, latest, upstreams] = await Promise.all([api("status"), api("events"), api("upstreams")]);
  dockerDiscoveryProject = status.docker_discovery_project || "";
  renderUpstreams(upstreams);
  events = latest;
  const s = status.summary;
  for (const key of ["requests", "blocked", "detected", "errors"])
    $("#metric-" + key).textContent = s[key].toLocaleString();
  $("#block-rate").textContent =
    (s.requests ? (s.blocked * 100) / s.requests : 0).toFixed(1) +
    "% of incoming traffic";
  $("#engine-version").textContent =
    "Coraza " +
    status.engine_version.split("-0.")[0] +
    (status.engine_version.includes("-0.")
      ? " (pinned development revision)"
      : "");
  $("#engine-version").title = status.engine_version;
  const storage = status.storage,
    resources = status.resources;
  const audit = status.audit;
  $("#audit-health").textContent =
    `${audit.healthy ? "Healthy" : "Unavailable"} · ${audit.records} records · ${(audit.bytes / 1048576).toFixed(2)} / ${(audit.max_bytes / 1048576).toFixed(0)} MiB`;
  $("#audit-health").classList.toggle("error", !audit.healthy);
  const auditDelivery = status.audit_export;
  $("#audit-export-health").textContent = !auditDelivery.enabled
    ? "Disabled"
    : `${auditDelivery.paused ? "Paused" : auditDelivery.healthy ? "Healthy" : "Retrying"} · ${auditDelivery.acknowledged_records} acknowledged · ${auditDelivery.pending_records} pending · ${auditDelivery.failures} failed attempts`;
  $("#audit-export-health").classList.toggle("error", !auditDelivery.healthy);
  $("#audit-export-health").title = auditDelivery.last_error || "";
  renderCertificates(status);
  $("#storage-health").textContent =
    `${storage.healthy ? "Healthy" : "Degraded"} · ${storage.stored} retained · ${storage.pending_writes} pending · ${storage.queue_dropped} dropped · ${storage.write_failed} failed · ${storage.ingest_timeouts} ingest timeouts · ${storage.write_retries} write retries`;
  $("#storage-health").title = storage.last_error || "";
  $("#storage-health").classList.toggle("error", !storage.healthy);
  const delivery = storage.export;
  $("#export-health").textContent = !delivery.enabled
    ? "Disabled"
    : `${delivery.paused ? "Paused" : delivery.healthy ? "Healthy" : "Retrying"} · ${delivery.pending_records} pending · ${delivery.acked_records} acknowledged · ${delivery.failures} failed attempts`;
  $("#export-health").title = delivery.last_error || delivery.endpoint || "";
  $("#export-health").classList.toggle("error", !delivery.healthy);
  $("#event-accounting").textContent =
    `${storage.committed_occurrences.toLocaleString()} committed occurrences in ${storage.committed_records.toLocaleString()} records · overload rows contain explicit counts`;
  $("#retention-info").textContent =
    `${storage.max_rows.toLocaleString()} events · ${storage.retention_days} days · ${storage.max_database_bytes / 1048576} MiB main database cap`;
  $("#resource-health").textContent =
    `${resources.active}/${resources.max_concurrent} active · ${Math.ceil(resources.reserved_buffer_bytes / 1048576)}/${resources.buffer_budget_bytes / 1048576} MiB buffer reservations · ${resources.overload_rejections} overload rejections · ${resources.rate_rejections} rate rejections · ${resources.fairness_rejections} share rejections`;
  const appCount = Math.max(1, status.applications.length);
  $("#admission-share").textContent =
    config.schema_version === 2
      ? `Current process shares allocate up to ${Math.floor(resources.max_concurrent / appCount)} concurrent requests and ${Math.floor(resources.buffer_budget_bytes / appCount / 1048576)} MiB of buffer reservations per application. Lower application limits reduce that ceiling.`
      : "Save explicit application hostnames to enable application shares and rate controls.";
  $("#crs-version").textContent = "OWASP CRS " + status.crs_version;
  const identity = status.client_identity;
  $("#proxy-identity").textContent = identity.trusted_networks.length
    ? `${identity.profile} · trusted ${identity.trusted_networks.join(", ")} · ${identity.forwarded_requests} forwarded · ${identity.invalid_headers} invalid`
    : "Direct connection identity · forwarding headers are untrusted";
  $("#proxy-identity").title =
    `Startup trust configuration SHA-256 ${identity.config_sha256}`;
  const reputation = status.reputation;
  $("#reputation-status").textContent = reputation?.enabled
    ? `Observe only · ${reputation.fresh ? "Current" : reputation.last_sync ? "Stale" : "Waiting for first sync"}${reputation.retrying ? " · Retrying" : ""} · ${reputation.matches} matches · ${reputation.suppressed_samples} samples suppressed`
    : "Disabled";
  $("#uptime").textContent =
    Math.floor(s.uptime_seconds / 3600) +
    "h " +
    Math.floor((s.uptime_seconds % 3600) / 60) +
    "m";
  chart(s.series);
  renderRecentEvents();
  $("#connection").textContent = "● Connected";
  $("#connection").classList.remove("offline");
  $("#last-updated").textContent = "Updated " + new Date().toLocaleTimeString();
  if (config && status.revision !== config.revision && !busy)
    notice(
      "The active policy changed in another session. Use Discard changes to reload it before editing.",
      true,
    );
}
async function initialize() {
  try {
    authenticationOptions = await api("auth/options");
    renderAuthenticationOptions();
    currentUser = await api("me");
    config = currentUser.mfa_enrollment_required ? null : await api("config");
    signedIn = true;
    $("#login").hidden = true;
    $("#shell").hidden = false;
    if (config) { fillForm(); renderPolicy(); } else { permissions(); }
    navigate(location.hash.slice(1));
    await telemetry();
  } catch (e) {
    showLogin();
    $("#login-error").textContent =
      e.message === "Sign in required" ? "" : e.message;
  }
}
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const button = $("#login-form button");
  button.disabled = true;
  try {
    await api(
      "login",
      "POST",
      $("#login-method").value === "account"
        ? {
            username: $("#login-username").value.trim(),
            password: $("#login-password").value,
            code: $("#login-code").value,
          }
        : { token: $("#token").value.trim() },
    );
    $("#token").value = "";
    $("#login-password").value = "";
    $("#login-code").value = "";
    $("#login-error").textContent = "";
    await initialize();
  } catch (err) {
    $("#login-error").textContent = err.message;
  } finally {
    button.disabled = false;
  }
});
$("#logout").addEventListener("click", async () => {
  if (dirty && !confirm("Sign out and discard unsaved changes?")) return;
  try {
    await api("logout", "POST", {});
    showLogin();
  } catch (e) {
    notice(e.message, true);
  }
});
$("#refresh").addEventListener("click", async () => {
  try {
    await telemetry();
    if (!currentUser.mfa_enrollment_required) await loadStoredEvents();
  } catch (e) {
    notice(e.message, true);
  }
});
function download(name, value) {
  const blob = new Blob([JSON.stringify(value, null, 2)], {
      type: "application/json",
    }),
    url = URL.createObjectURL(blob),
    a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
$("#export-events").addEventListener("click", () =>
  download("openwaf-events-loaded.json", storedEvents),
);
$("#export-config").addEventListener("click", async () => {
  try {
    download("openwaf-policy.json", await api("config"));
  } catch (e) {
    notice(e.message, true);
  }
});
function clearFeedbackPreview() {
  $("#feedback-preview").value = "";
  $("#feedback-preview").hidden = true;
  $("#download-feedback").disabled = true;
}
$("#feedback-days").addEventListener("change", clearFeedbackPreview);
$("#preview-feedback").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  const days = $("#feedback-days").value;
  clearFeedbackPreview();
  button.disabled = true;
  try {
    const report = await api(`feedback?days=${days}`);
    if ($("#feedback-days").value !== days || $("#feedback-panel").hidden) return;
    $("#feedback-preview").value = JSON.stringify(report, null, 2);
    $("#feedback-preview").hidden = false;
    $("#download-feedback").disabled = false;
    $("#feedback-status").textContent = `Report covers ${report.days_with_observations} observed days.`;
  } catch (error) {
    $("#feedback-status").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
$("#download-feedback").addEventListener("click", () => {
  const report = JSON.parse($("#feedback-preview").value);
  download(`jiro-feedback-${report.window_days}d.json`, report);
});
$("#feedback-confirm-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.submitter;
  button.disabled = true;
  try {
    await api("feedback/confirm", "POST", { rule_id: Number($("#feedback-rule-id").value) });
    clearFeedbackPreview();
    $("#feedback-rule-id").value = "";
    $("#feedback-status").textContent = "False positive recorded. Preview the updated report before downloading.";
  } catch (error) {
    $("#feedback-status").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
async function loadAudit() {
  const result = await api("audit?limit=20");
  auditEntries = result.items;
  $("#audit-entries").replaceChildren(
    ...auditEntries.map((entry) => {
      const row = document.createElement("tr");
      row.title = `Entry ${entry.sequence} · Correlation ${entry.correlation} · SHA-256 ${entry.hash}`;
      for (const value of [
        new Date(entry.time).toLocaleString(),
        entry.operation,
        entry.actor,
        entry.outcome,
        entry.revision || "—",
      ]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      }
      return row;
    }),
  );
}
$("#refresh-audit").addEventListener("click", () =>
  loadAudit().catch((e) => notice(e.message, true)),
);
$("#export-audit").addEventListener("click", () =>
  download("openwaf-administration-loaded.json", auditEntries),
);
$("#reload-certificate").addEventListener("click", async () => {
  $("#reload-certificate").disabled = true;
  try {
    await api("certificates/reload", "POST", {});
    notice("Certificate files validated and the active certificate refreshed.");
    await loadAudit();
  } catch (e) {
    notice(e.message, true);
  } finally {
    await telemetry().catch((e) => notice(e.message, true));
  }
});
$("#renew-certificate").addEventListener("click", async () => {
  const button = $("#renew-certificate");
  button.disabled = true;
  try {
    renderCertificateRenewal(await api("certificates/renewal", "POST", {}));
    await telemetry();
  } catch (e) {
    notice(e.message, true);
    await telemetry().catch(() => {});
  }
});

const pathRuleFields = [
  { key: "id", label: "Rule ID", maxLength: 64, placeholder: "restrict-admin" },
  { key: "path", label: "Path", maxLength: 512, placeholder: "/admin" },
  { key: "match", label: "Path match", options: { exact: "Exact", prefix: "Path prefix" } },
  { key: "method", label: "HTTP method", maxLength: 32, placeholder: "* for all methods" },
  { key: "source_cidr", label: "Source CIDR (optional)", maxLength: 80, placeholder: "192.0.2.0/24" },
  { key: "action", label: "Action", options: { deny_log: "Deny and log", allow_log: "Allow and log" } },
];

function renderPathRules() {
  const updateOrder = () => {
    dirty = true;
    draftStatus();
    renderPathRules();
    permissions();
  };
  const rows = draftPathRules.map((rule, index) => {
    const row = document.createElement("fieldset");
    row.className = "exception-card";
    const legend = document.createElement("legend");
    legend.textContent = "Priority " + (index + 1);
    const fields = document.createElement("div");
    fields.className = "field-grid";
    for (const field of pathRuleFields) {
      const label = document.createElement("label");
      label.textContent = field.label;
      const input = document.createElement(field.options ? "select" : "input");
      if (field.options) {
        for (const [value, name] of Object.entries(field.options)) {
          input.add(new Option(name, value));
        }
      } else {
        input.maxLength = field.maxLength;
        input.placeholder = field.placeholder;
      }
      input.value = rule[field.key] ?? "";
      input.addEventListener("input", () => { rule[field.key] = input.value.trim(); });
      label.append(input);
      fields.append(label);
    }
    const actions = document.createElement("div");
    actions.className = "exception-actions";
    for (const [label, offset] of [["Move up", -1], ["Move down", 1], ["Remove", 0]]) {
      const destination = index + offset;
      if (destination < 0 || destination >= draftPathRules.length) continue;
      const button = document.createElement("button");
      button.className = "secondary";
      button.type = "button";
      button.textContent = label;
      button.addEventListener("click", () => {
        draftPathRules.splice(index, 1);
        if (offset) draftPathRules.splice(destination, 0, rule);
        updateOrder();
        const target = Math.min(destination, draftPathRules.length - 1);
        const nextRow = $("#path-access-rules").children[target];
        (nextRow?.querySelector("button") || $("#add-path-rule")).focus();
      });
      actions.append(button);
    }
    row.append(legend, fields, actions);
    return row;
  });
  $("#path-access-rules").replaceChildren(...rows);
  $("#add-path-rule").hidden = rows.length >= 32;
}

$("#add-path-rule").addEventListener("click", () => {
  draftPathRules.push({ id: "", match: "exact", path: "", method: "*", action: "deny_log" });
  dirty = true;
  draftStatus();
  renderPathRules();
  permissions();
  $("#path-access-rules").lastElementChild.querySelector("input").focus();
});

function renderExceptions() {
  const list = $("#scoped-exceptions");
  const cards = draftExceptions.map((item, index) => {
    const card = document.createElement("div");
    card.className = "exception-card";
    const header = document.createElement("div");
    header.className = "exception-heading";
    const title = document.createElement("strong");
    title.textContent = item.id;
    header.append(title);
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent =
      item.expires_at && Date.parse(item.expires_at) <= Date.now()
        ? "EXPIRED"
        : "SCOPED";
    header.append(badge);
    const scope = document.createElement("code");
    scope.textContent = `${item.method} ${item.path} · ${item.collection}:${item.parameter}`;
    const rules = document.createElement("small");
    rules.textContent =
      "Rules " + item.rule_ids.join(", ") + " · Owner: " + item.owner;
    const reason = document.createElement("p");
    reason.textContent = item.reason;
    const expiry = document.createElement("small");
    expiry.textContent = item.expires_at
      ? "Expires " + new Date(item.expires_at).toLocaleString()
      : "No expiry set";
    const actions = document.createElement("div");
    actions.className = "exception-actions";
    for (const [label, handler] of [
      ["Edit", () => openException(index)],
      [
        "Remove",
        () => {
          draftExceptions.splice(index, 1);
          dirty = true;
          draftStatus();
          renderExceptions();
        },
      ],
    ]) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "secondary";
      b.textContent = label;
      b.addEventListener("click", handler);
      actions.append(b);
    }
    card.append(header, scope, rules, reason, expiry, actions);
    return card;
  });
  if (!cards.length) {
    const p = document.createElement("p");
    p.className = "empty";
    p.textContent = "No scoped exceptions in this policy.";
    cards.push(p);
  }
  list.replaceChildren(...cards);
}
function openException(index = -1, source = null) {
  editingException = index;
  eventExceptionSource = source;
  $("#exception-form").reset();
  const eventSource = $("#exception-event-source");
  eventSource.hidden = !source;
  eventSource.textContent = source ? `Started from event ${source.id} · revision ${source.revision}` : "";
  $("#exception-error").textContent = "";
  $("#exception-title").textContent =
    index < 0 ? "Add scoped exception" : "Edit scoped exception";
  const e =
    index < 0
      ? {
          id: "exception-" + crypto.randomUUID().slice(0, 8),
          method: source?.method || "GET",
          path: source?.path || "",
          collection: source ? source.collection : "ARGS_GET",
          parameter: source?.parameter || "",
          rule_ids: source ? [source.rule] : [],
        }
      : draftExceptions[index];
  for (const [field, key] of [
    ["id", "id"],
    ["method", "method"],
    ["path", "path"],
    ["collection", "collection"],
    ["parameter", "parameter"],
    ["owner", "owner"],
    ["reason", "reason"],
  ])
    $("#exception-" + field).value = e[key] || "";
  $("#exception-rules").value = e.rule_ids.join(", ");
  $("#exception-method").disabled = !!source;
  $("#exception-collection").disabled = !!source?.collection;
  for (const field of ["path", "parameter", "rules"]) $("#exception-" + field).readOnly = !!source;
  if (e.expires_at) {
    const date = new Date(e.expires_at);
    $("#exception-expiry").value = new Date(
      date.getTime() - date.getTimezoneOffset() * 60000,
    )
      .toISOString()
      .slice(0, 16);
  }
  $("#exception-dialog").showModal();
}
$("#add-exception").addEventListener("click", () => openException());
$("#close-exception").addEventListener("click", () =>
  $("#exception-dialog").close(),
);
$("#exception-form").addEventListener("submit", (event) => {
  event.preventDefault();
  try {
    const id = $("#exception-id").value.trim();
    if (draftExceptions.some((e, i) => e.id === id && i !== editingException))
      throw Error("This exception ID already exists.");
    const ids = $("#exception-rules").value.trim();
    if (!/^[\d,\s]+$/.test(ids))
      throw Error("Enter numeric rule IDs separated by commas or spaces.");
    const rule_ids = ids
      .split(/[,\s]+/)
      .filter(Boolean)
      .map(Number);
    if (
      !rule_ids.length ||
      rule_ids.length > 30 ||
      new Set(rule_ids).size !== rule_ids.length ||
      rule_ids.some((id) => id < 913000 || id >= 949000)
    )
      throw Error(
        "Choose 1–30 unique CRS detection rule IDs from 913000–948999.",
      );
    const e = {
      id,
      method: $("#exception-method").value,
      path: $("#exception-path").value.trim(),
      collection: $("#exception-collection").value,
      parameter: $("#exception-parameter").value.trim(),
      rule_ids,
      owner: $("#exception-owner").value.trim(),
      reason: $("#exception-reason").value.trim(),
    };
    if (eventExceptionSource) {
      if (!e.collection) throw new Error("Choose the original field source from your application workflow.");
      e.reason += ` [event ${eventExceptionSource.id} · revision ${eventExceptionSource.revision}]`;
      if (new TextEncoder().encode(e.reason).length > 500)
        throw new Error("Shorten the reason to leave room for the source event reference.");
    }
    if ($("#exception-expiry").value)
      e.expires_at = new Date($("#exception-expiry").value).toISOString();
    if (editingException < 0) draftExceptions.push(e);
    else draftExceptions[editingException] = e;
    dirty = true;
    draftStatus();
    renderExceptions();
    $("#exception-dialog").close();
  } catch (e) {
    $("#exception-error").textContent = e.message;
  }
});

async function loadHistory() {
  const history = await api("config/history");
  const rows = history.map((entry) => {
    const tr = document.createElement("tr");
    for (const text of [
      "r" +
        entry.revision +
        (entry.revision === config.revision ? " · active" : ""),
      new Date(entry.created_at).toLocaleString(),
      entry.actor,
      entry.reason +
        (entry.restored_from ? " · restored from r" + entry.restored_from : ""),
    ]) {
      const td = document.createElement("td");
      td.textContent = text;
      td.className = "history-cell";
      tr.append(td);
    }
    const td = document.createElement("td"),
      button = document.createElement("button");
    button.className = "secondary";
    button.type = "button";
    button.textContent = "Compare";
    button.addEventListener("click", () =>
      compareRevision(entry.revision).catch((e) => notice(e.message, true)),
    );
    td.append(button);
    tr.append(td);
    return tr;
  });
  $("#policy-history").replaceChildren(...rows);
}
async function compareRevision(revision) {
  const snapshot = await api("config/history/" + revision);
  comparedSchema = snapshot.config.schema_version;
  comparedRevision = revision;
  $("#revision-title").textContent =
    "Revision " +
    revision +
    " compared with active revision " +
    config.revision;
  const changes = [];
  for (const key of new Set([
    ...Object.keys(config),
    ...Object.keys(snapshot.config),
  ])) {
    if (key === "revision") continue;
    if (JSON.stringify(config[key]) !== JSON.stringify(snapshot.config[key]))
      changes.push(
        key +
          "\nActive: " +
          JSON.stringify(config[key], null, 2) +
          "\nSelected: " +
          JSON.stringify(snapshot.config[key], null, 2),
      );
  }
  $("#revision-diff").textContent = changes.length
    ? changes.join("\n\n")
    : "No setting differences. Revision numbers are excluded from this comparison.";
  $("#rollback-error").textContent = "";
  $("#rollback-reason").value = "";
  $("#rollback-policy").disabled =
    revision === config.revision || currentUser.role === "viewer";
  $("#revision-dialog").showModal();
}
$("#close-revision").addEventListener("click", () =>
  $("#revision-dialog").close(),
);
$("#reload-history").addEventListener("click", () =>
  loadHistory().catch((e) => notice(e.message, true)),
);
$("#rollback-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (busy) return;
  if (
    config.schema_version === 2 &&
    comparedSchema === 1 &&
    !confirm(
      "This revision restores the original catch-all application and replaces every current hostname binding. Restore the whole deployment?",
    )
  )
    return;
  if (
    dirty &&
    !confirm("Restore this revision and discard your unsaved draft?")
  )
    return;
  lock(true);
  $("#rollback-policy").disabled = true;
  try {
    config = await api("config/rollback", "POST", {
      revision: config.revision,
      target_revision: comparedRevision,
      reason: $("#rollback-reason").value.trim(),
    });
    fillForm();
    renderPolicy();
    await loadHistory();
    $("#revision-dialog").close();
    notice("Previous settings restored as revision " + config.revision + ".");
  } catch (e) {
    $("#rollback-error").textContent = e.message;
  } finally {
    lock(false);
    $("#rollback-policy").disabled =
      comparedRevision === config.revision || currentUser.role === "viewer";
  }
});
window.addEventListener("beforeunload", (e) => {
  if (dirty) {
    e.preventDefault();
    e.returnValue = "";
  }
});
setInterval(async () => {
  if (!signedIn || busy) return;
  try {
    await telemetry();
  } catch (e) {
    $("#connection").textContent = "● Disconnected";
    $("#connection").classList.add("offline");
  }
}, 5000);
initialize();

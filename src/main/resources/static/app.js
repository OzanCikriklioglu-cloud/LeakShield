const state = {
    scenarios: [],
    proxyTargets: [],
    token: null
};

async function loadDashboard() {
    const [overviewResponse, healthResponse, scenariosResponse, liveResponse, proxyTargetsResponse] = await Promise.all([
        fetch("/demo/overview"),
        fetch("/actuator/health"),
        fetch("/demo/scenarios"),
        fetch("/demo/live"),
        fetch("/demo/proxy-targets")
    ]);

    if (!overviewResponse.ok || !scenariosResponse.ok || !liveResponse.ok || !proxyTargetsResponse.ok) {
        throw new Error("Failed to load dashboard data");
    }

    const overview = await overviewResponse.json();
    const health = healthResponse.ok ? await healthResponse.json() : { status: "UNKNOWN" };
    const live = await liveResponse.json();

    state.scenarios = await scenariosResponse.json();
    state.proxyTargets = await proxyTargetsResponse.json();

    setText("loadedRules", overview.loadedRules);
    setText("activeEndpoints", overview.activeEndpoints);
    setText("totalIncidents", overview.totalIncidents);
    setText("alerts", overview.alerts);
    setText("blockedIncidents", overview.blockedIncidents);
    setText("redactedIncidents", overview.redactedIncidents);
    setText("warnedIncidents", overview.warnedIncidents);
    setText("summary", `${overview.summary} Current system health: ${health.status}.`);

    const capabilities = document.getElementById("capabilities");
    capabilities.innerHTML = "";
    overview.capabilities.forEach((item) => {
        const li = document.createElement("li");
        li.textContent = item;
        capabilities.appendChild(li);
    });

    renderScenarios();
    renderProxyTargets();
    renderLiveData(live);
    wireModal();
    wireProxyToken();
}

function renderScenarios() {
    const scenarioGrid = document.getElementById("scenarioGrid");
    scenarioGrid.innerHTML = "";

    state.scenarios.forEach((scenario) => {
        const card = document.createElement("article");
        card.className = "scenario-card";

        const title = document.createElement("h3");
        title.textContent = scenario.title;

        const story = document.createElement("p");
        story.textContent = scenario.attackerStory;

        const actions = document.createElement("div");
        actions.className = "scenario-actions";

        const runButton = document.createElement("button");
        runButton.className = "button primary";
        runButton.type = "button";
        runButton.textContent = "Run Real Test";
        runButton.addEventListener("click", () => runScenario(scenario));

        const detailsButton = document.createElement("button");
        detailsButton.className = "button ghost";
        detailsButton.type = "button";
        detailsButton.textContent = "Show Code";
        detailsButton.addEventListener("click", () => openModal(scenario));

        actions.append(runButton, detailsButton);
        card.append(title, story, actions);
        scenarioGrid.appendChild(card);
    });
}

async function runScenario(scenario) {
    const response = await fetch(scenario.endpoint, { method: scenario.method });
    if (!response.ok) {
        throw new Error(`Scenario failed: ${scenario.title}`);
    }

    const result = await response.json();
    const action = (result.action || "warn").toLowerCase();
    const badge = document.getElementById("resultAction");

    badge.textContent = result.action;
    badge.className = `badge ${action}`;
    setText("resultScore", `Risk score: ${result.riskScore}`);
    setText("resultExplanation", result.explanation);
    setText("resultIncident", `Incident: ${result.incidentId || "none"}`);
    setText("resultAlert", `Alert created: ${result.alertCreated ? "yes" : "no"}`);

    const resultSignals = document.getElementById("resultSignals");
    resultSignals.innerHTML = "";

    const signals = [
        `Secret type: ${result.primarySecretType}`,
        `Rules: ${result.matchedRules.join(", ") || "none"}`,
        `PII: ${result.piiTypes.join(", ") || "none"}`
    ];

    signals.forEach((signal) => {
        const li = document.createElement("li");
        li.textContent = signal;
        resultSignals.appendChild(li);
    });

    document.getElementById("resultPreview").innerHTML = `<code>${escapeHtml(result.responsePreview)}</code>`;
    await refreshLiveData();
}

function openModal(scenario) {
    setText("modalTitle", scenario.title);
    setText("modalStory", scenario.attackerStory);
    setText("modalCurl", scenario.curlExample);
    setText("modalRequest", `${scenario.method} ${scenario.endpoint}`);
    setText("modalProxy", scenario.proxyPath);
    document.querySelector("#modalBody code").textContent = scenario.sampleResponseBody;
    document.getElementById("codeModal").showModal();
}

function renderLiveData(live) {
    const queueGrid = document.getElementById("queueGrid");
    queueGrid.innerHTML = "";

    live.queues.forEach((queue) => {
        const card = document.createElement("article");
        card.className = "queue-card";
        card.innerHTML = `
            <span class="label">${queue.name}</span>
            <strong>${queue.ready}</strong>
            <p class="muted">Consumers: ${queue.consumers}</p>
        `;
        queueGrid.appendChild(card);
    });

    renderTable(
        document.getElementById("incidentRows"),
        live.incidents,
        (incident) => [incident.action, incident.secretType, incident.requestPath, String(incident.responseStatus)]
    );
    renderTable(
        document.getElementById("deliveryRows"),
        live.deliveries,
        (delivery) => [delivery.scenarioId, delivery.status, String(delivery.attempt), delivery.queue]
    );
}

function renderProxyTargets() {
    const proxyGrid = document.getElementById("proxyGrid");
    proxyGrid.innerHTML = "";

    state.proxyTargets.forEach((target) => {
        const card = document.createElement("article");
        card.className = "scenario-card";
        card.innerHTML = `<h3>${target.title}</h3><p>${target.expectation}</p>`;

        const button = document.createElement("button");
        button.className = "button primary";
        button.type = "button";
        button.textContent = "Run Through Proxy";
        button.addEventListener("click", () => runProxyTarget(target));

        card.appendChild(button);
        proxyGrid.appendChild(card);
    });
}

function wireProxyToken() {
    const tokenButton = document.getElementById("issueTokenButton");
    tokenButton.addEventListener("click", async () => {
        const response = await fetch("/demo/auth/token");
        if (!response.ok) {
            throw new Error("Failed to issue demo JWT");
        }

        const token = await response.json();
        state.token = token.accessToken;
        setText("tokenHeader", token.authorizationHeader);
        setText("proxyHint", `Token ready until ${token.expiresAt}. Sample: ${token.method} ${token.sampleProxyPath}`);
    });
}

async function runProxyTarget(target) {
    if (!state.token) {
        throw new Error("Request a demo JWT first");
    }

    const response = await fetch(target.path, {
        headers: {
            Authorization: `Bearer ${state.token}`
        }
    });
    const body = await response.text();
    document.getElementById("proxyPreview").innerHTML = `<code>${escapeHtml(`${response.status} ${response.statusText}\n\n${body}`)}</code>`;
    await refreshLiveData();
}

async function refreshLiveData() {
    const response = await fetch("/demo/live");
    if (!response.ok) {
        throw new Error("Failed to refresh live demo state");
    }
    const live = await response.json();
    renderLiveData(live);
}

function renderTable(tbody, rows, projector) {
    tbody.innerHTML = "";
    rows.forEach((row) => {
        const tr = document.createElement("tr");
        projector(row).forEach((cell) => {
            const td = document.createElement("td");
            td.textContent = cell;
            tr.appendChild(td);
        });
        tbody.appendChild(tr);
    });

    if (!rows.length) {
        const tr = document.createElement("tr");
        tr.innerHTML = "<td colspan=\"4\">No data yet.</td>";
        tbody.appendChild(tr);
    }
}

function wireModal() {
    const modal = document.getElementById("codeModal");
    document.getElementById("closeModal").addEventListener("click", () => modal.close());
    modal.addEventListener("click", (event) => {
        const rect = modal.getBoundingClientRect();
        const inside =
            rect.top <= event.clientY &&
            event.clientY <= rect.top + rect.height &&
            rect.left <= event.clientX &&
            event.clientX <= rect.left + rect.width;

        if (!inside) {
            modal.close();
        }
    });
}

function setText(id, value) {
    const element = document.getElementById(id);
    if (element) {
        element.textContent = value;
    }
}

function escapeHtml(value) {
    return value
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;");
}

loadDashboard().catch((error) => {
    setText("summary", `Dashboard could not load dynamic data: ${error.message}`);
    setText("proxyHint", error.message);
});

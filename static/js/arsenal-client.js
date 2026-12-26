/* Shared API client for the curated-arsenal UI.
 *
 * Two secrets live in this tab and nowhere else:
 *   - the arsenal API key, sent as X-Arsenal-Key
 *   - the HackerOne API username and token, sent as X-HackerOne-Username and
 *     X-HackerOne-Token so the server can pull the program's real scope
 *
 * Both are kept in sessionStorage, which dies with the tab. They are never put
 * in a URL, never written to the page, and never shown back to the user: every
 * secret field is only ever typed into, never filled from storage. The prompt
 * for the arsenal key is a fallback for when the panel was not used; the panel
 * is the path that works on a phone.
 */
(function () {
    const KEY = "arsenalApiKey";
    const H1_USER = "arsenalHackerOneUser";
    const H1_TOKEN = "arsenalHackerOneToken";
    const INT_USER = "arsenalIntigritiUser";
    const INT_TOKEN = "arsenalIntigritiToken";
    /* Which platform the selected program is on. The selection is one answer
     * ("which program"), and this is the other half of it: the same handle can
     * live on both platforms, and a scan verified against the one the user did
     * not pick is worse than no scan. */
    const PROGRAM_SOURCE = "arsenalProgramSource";
    /* The code-of-conduct answers, and which Intigriti program is selected.
     * Both live in this tab with the credentials: the answers are the
     * researcher's own statement and the selection is theirs. */
    const INT_ATTEST = "arsenalIntigritiAttestation";
    const INT_SELECT = "arsenalIntigritiSelection";

    /* Asked at most once per page load, so a dismissed or missing dialog does
     * not stall every scan. The settings panel is the reliable way in. */
    let askedForKey = false;

    function hasKey() {
        return Boolean(sessionStorage.getItem(KEY));
    }

    function getKey() {
        let key = sessionStorage.getItem(KEY) || "";
        if (!key && !askedForKey) {
            askedForKey = true;
            const entered = window.prompt(
                "Paste your arsenal API key. It stays in this browser tab only. " +
                    "You can also paste it into the settings panel on the page."
            );
            key = (entered || "").trim();
            if (key) {
                sessionStorage.setItem(KEY, key);
            }
        }
        return key;
    }

    let repaintKeyState = function () {
        /* replaced by the panel once it is rendered */
    };

    function setKey(key) {
        const trimmed = (key || "").trim();
        if (trimmed) {
            sessionStorage.setItem(KEY, trimmed);
        } else {
            sessionStorage.removeItem(KEY);
        }
        repaintKeyState();
    }

    function clearKey() {
        sessionStorage.removeItem(KEY);
        repaintKeyState();
    }

    function hackeroneCredentials() {
        return {
            username: sessionStorage.getItem(H1_USER) || "",
            token: sessionStorage.getItem(H1_TOKEN) || ""
        };
    }

    /* The two headers a scan needs so the server can read the program's own
     * scope. One function, so a surface that sends them cannot name a
     * different store or a different header than the rest of the page: the
     * workbench scanners built their own headers once and sent none of these,
     * and the server answered "no HackerOne credentials were sent" while the
     * credential sat in the same tab. */
    function hackeroneHeaders() {
        const creds = hackeroneCredentials();
        if (!creds.username || !creds.token) {
            return {};
        }
        return { "X-HackerOne-Username": creds.username, "X-HackerOne-Token": creds.token };
    }

    function setHackeroneCredentials(username, token) {
        if (username) {
            sessionStorage.setItem(H1_USER, username.trim());
        } else {
            sessionStorage.removeItem(H1_USER);
        }
        if (token) {
            sessionStorage.setItem(H1_TOKEN, token.trim());
        } else {
            sessionStorage.removeItem(H1_TOKEN);
        }
    }

    function clearHackeroneCredentials() {
        sessionStorage.removeItem(H1_USER);
        sessionStorage.removeItem(H1_TOKEN);
    }

    /* The Intigriti pair, stored the same way and for the same reason: the
     * token lives in this tab and is sent per request, never kept on the
     * server. The username is not a secret, and a program's required header is
     * written with a <username> placeholder, so a run needs it to send the
     * header the program asked for. */
    function intigritiCredentials() {
        return {
            token: sessionStorage.getItem(INT_TOKEN) || "",
            username: sessionStorage.getItem(INT_USER) || ""
        };
    }

    function setIntigritiCredentials(token, username) {
        if (token) {
            sessionStorage.setItem(INT_TOKEN, token.trim());
        } else {
            sessionStorage.removeItem(INT_TOKEN);
        }
        if (username) {
            sessionStorage.setItem(INT_USER, username.trim());
        } else {
            sessionStorage.removeItem(INT_USER);
        }
    }

    function clearIntigritiCredentials() {
        sessionStorage.removeItem(INT_TOKEN);
        sessionStorage.removeItem(INT_USER);
    }

    /* Intigriti's code of conduct asks the researcher to attest that a finding
     * was directly discovered, tested and understood, and to disclose when and
     * how AI was used. Those answers are the researcher's, so they are typed
     * here, kept in this tab, and sent with the run that they are attested for.
     * Nothing fills them in, and a run without them is refused: the refusal
     * names the questions, which is how they get answered the first time. */
    function intigritiAttestation() {
        try {
            const raw = sessionStorage.getItem(INT_ATTEST);
            return raw ? JSON.parse(raw) : null;
        } catch (error) {
            return null;
        }
    }

    function setIntigritiAttestation(answers) {
        if (!answers || typeof answers !== "object") {
            sessionStorage.removeItem(INT_ATTEST);
            return;
        }
        sessionStorage.setItem(INT_ATTEST, JSON.stringify(answers));
    }

    function intigritiSelection() {
        try {
            const raw = sessionStorage.getItem(INT_SELECT);
            return raw ? JSON.parse(raw) : null;
        } catch (error) {
            return null;
        }
    }

    function setIntigritiSelection(selection) {
        if (!selection || !selection.id) {
            sessionStorage.removeItem(INT_SELECT);
            return;
        }
        sessionStorage.setItem(INT_SELECT, JSON.stringify(selection));
    }

    /* Routes that run a tool and check a scope. When a program is selected in
     * the panel, every one of them carries that handle and asks the server for
     * the strict path, so the server decides and the panel cannot loosen it. */
    /* Every POST that carries a JSON body gets the selection, except the two
     * routes that never scan. A new scan route therefore inherits the selection
     * instead of silently running without it. */
    const UN_SCOPED_ROUTES = ["/api/hackerone/", "/api/chat/"];

    const ALLOW_ATTESTED = "arsenalAllowAttested";

    function attestedAllowed() {
        return sessionStorage.getItem(ALLOW_ATTESTED) === "1";
    }

    /* With no program selected, a scan needs an explicit opt-in to run on the
     * caller's own declaration. Without this the page could not run a scan at
     * all when HackerOne credentials were absent, and the refusal it got named a
     * switch the page never offered. Never applied when a program is selected:
     * that path is strict. */
    function applyAttested(url, settings) {
        if (!attestedAllowed()) {
            return settings;
        }
        if (programHandle()) {
            return settings;
        }
        if (url.indexOf("/api/") !== 0 || typeof settings.body !== "string") {
            return settings;
        }
        let body;
        try {
            body = JSON.parse(settings.body);
        } catch (error) {
            return settings;
        }
        body.allow_attested = true;
        let declared = body.target || "";
        if (!declared && typeof body.args === "string") {
            declared = body.args.split(/[\s,]+/)[0];
        }
        if (!declared && Array.isArray(body.args) && body.args.length) {
            declared = String(body.args[0]);
        }
        if (declared && !body.scope_entry) {
            body.scope_entry = String(declared).trim();
        }
        settings.body = JSON.stringify(body);
        return settings;
    }

    function applySelectedProgram(url, settings) {
        const handle = programHandle();
        if (!handle || typeof settings.body !== "string") {
            return settings;
        }
        if (url.indexOf("/api/") !== 0) {
            return settings;
        }
        if (UN_SCOPED_ROUTES.some(function (route) { return url.indexOf(route) === 0; })) {
            return settings;
        }
        let body;
        try {
            body = JSON.parse(settings.body);
        } catch (error) {
            return settings;
        }
        body.program = handle;
        body.scope_mode = "program";
        /* The platform travels with the request. Without it the server can only
         * guess, and a guess is how a scan ends up verified against a program
         * with the same handle on the other platform. */
        const source = programSource();
        body.program_source = source;
        const selected = currentProgram();
        const storedHandle = selected && selected.handle
            ? String(selected.handle).trim().toLowerCase()
            : "";
        const typed = handle.trim().toLowerCase();
        const sameSelection = !storedHandle || typed === storedHandle;
        const id = selected && (selected.program_id || selected.id);
        if (source === "intigriti" && id && sameSelection) {
            body.program_id = String(id);
        }
        settings.body = JSON.stringify(body);
        return settings;
    }

    /* An Intigriti run carries the selection and the answers with it. The body
     * says which program the run is for; the answers say what the code of
     * conduct asks before anything is sent. This is additive on purpose: the
     * program selection is written by applySelectedProgram, and this only fills
     * in the source, the program id and the answers when the selection is an
     * Intigriti one. */
    function applyIntigritiAttestation(url, settings) {
        if (url.indexOf("/api/") !== 0 || typeof settings.body !== "string") {
            return settings;
        }
        let body;
        try {
            body = JSON.parse(settings.body);
        } catch (error) {
            return settings;
        }
        if (!body || typeof body !== "object" || Array.isArray(body)) {
            return settings;
        }
        const selected = intigritiSelection();
        if (body.program_source !== "intigriti" && !(selected && selected.source === "intigriti")) {
            return settings;
        }
        body.program_source = "intigriti";
        if (selected && selected.id && !body.program_id) {
            body.program_id = selected.id;
        }
        const answers = intigritiAttestation();
        if (answers && !body.ai_use) {
            body.ai_use = answers;
        }
        settings.body = JSON.stringify(body);
        return settings;
    }

    async function arsenalFetch(url, options) {
        const settings = applyIntigritiAttestation(
            url,
            applyAttested(url, applySelectedProgram(url, Object.assign({}, options || {})))
        );
        const headers = Object.assign({ "Content-Type": "application/json" }, settings.headers || {});
        const key = getKey();
        if (key) {
            headers["X-Arsenal-Key"] = key;
        }
        Object.assign(headers, hackeroneHeaders());
        /* Both pairs travel, and the body's program_source says which one the
         * request is for. The server refuses a program named as Intigriti when
         * no Intigriti token arrived, rather than falling back to HackerOne. */
        const intigriti = intigritiCredentials();
        if (intigriti.token) {
            headers["X-Intigriti-Token"] = intigriti.token;
        }
        if (intigriti.username) {
            headers["X-Intigriti-Username"] = intigriti.username;
        }
        settings.headers = headers;
        const response = await fetch(url, settings);
        let data = {};
        try {
            data = await response.json();
        } catch (error) {
            data = {};
        }
        if (response.status === 401) {
            askedForKey = true;
            // The key is kept: one route refusing it is not proof it is wrong,
            // and silently deleting it left the panel saying "accepted" over an
            // empty store. The panel shows the refusal instead.
            try {
                sessionStorage.setItem(
                    "arsenalKeyCheck",
                    JSON.stringify({ state: "bad", message: "\u2717 The server refused this key. Save and check it again." })
                );
            } catch (error) {
                /* nothing to record */
            }
            repaintKeyState();
            if (data && typeof data === "object") {
                data.hint =
                    "Set the Arsenal API key in the settings panel on this page, " +
                    "then run again.";
            }
        }
        return { ok: response.ok, status: response.status, data: data };
    }

    function errorText(data) {
        if (!data || !data.error) {
            return "";
        }
        const error = data.error;
        const parts = [error.message || error.code || "Request failed"];
        if (error.detail && error.detail.reason) {
            parts.push("[" + error.detail.reason + "]");
        }
        if (data.scan_id) {
            parts.push("scan " + data.scan_id);
        }
        if (data.hint) {
            parts.push(data.hint);
        }
        return parts.join(" ");
    }

    function authorizationText(data) {
        const authorization = data && data.authorization;
        if (!authorization) {
            return "";
        }
        const label = {
            verified_hackerone: "verified by HackerOne",
            verified_intigriti: "verified by Intigriti",
            verified: "verified by committed scope",
            attested: "attested by you, not verified"
        }[authorization.verification] || authorization.verification;
        let text = "program " + authorization.program + " / scope " + authorization.scope_entry + " / " + label;
        const asset = assetFor(authorization.scope_entry);
        if (asset) {
            const eligibility = eligibilityText(asset);
            text += eligibility ? " / " + eligibility : "";
        }
        return text;
    }

    /* The settings panel. Injected so both pages share one implementation, and
     * so the secret inputs can be password fields that are never repopulated.
     *
     * Saving is a check, not just a store: the key is sent to /api/whoami and
     * the HackerOne pair to /api/hackerone/check, and the panel shows what came
     * back. A refused credential is not stored. When the check itself cannot
     * run (an outage), the credential is stored and the panel says so, so an
     * outage never blocks him from working.
     */
    const KEY_STATE = "arsenalKeyCheck";
    const H1_STATE = "arsenalHackerOneCheck";
    const INT_STATE = "arsenalIntigritiCheck";

    function readCheck(name) {
        try {
            return JSON.parse(sessionStorage.getItem(name) || "null");
        } catch (error) {
            return null;
        }
    }

    function writeCheck(name, value) {
        if (value) {
            sessionStorage.setItem(name, JSON.stringify(value));
        } else {
            sessionStorage.removeItem(name);
        }
    }

    function paint(element, check) {
        if (!element) {
            return;
        }
        const state = (check && check.state) || "idle";
        element.className = "h1-status h1-" + state;
        element.textContent = (check && check.message) || "";
    }

    function ok(message) {
        return { state: "ok", message: "\u2713 " + message };
    }

    function bad(message) {
        return { state: "bad", message: "\u2717 " + message };
    }

    function warn(message) {
        return { state: "warn", message: "! " + message };
    }

    /* The program the panel is showing, kept so a scan result can be annotated
     * with the asset it matched. Findings are ours: the tool produces them, and
     * this only says which in-scope asset and eligibility they fall under. */
    function rememberProgram(detail, source) {
        const origin = String(
            source || (detail && detail.source) || ""
        ).trim().toLowerCase();
        try {
            if (detail) {
                sessionStorage.setItem("arsenalProgramDetail", JSON.stringify(detail));
                sessionStorage.setItem(PROGRAM_SOURCE, origin || "hackerone");
            } else {
                sessionStorage.removeItem("arsenalProgramDetail");
                sessionStorage.removeItem(PROGRAM_SOURCE);
            }
        } catch (error) {
            /* a full storage quota is not worth failing a scan over */
        }
        /* The field is the one answer to "which program", so it follows the
         * selection: the new handle on a selection, empty while a change is in
         * flight. A run in that window is refused for naming no program, which
         * is true, rather than being checked against the previous program's
         * policy. */
        try {
            const field = programField();
            if (field) {
                field.value = detail && detail.handle ? detail.handle : "";
            }
        } catch (error) {
            /* a page without the field is the home page's business, not a scan's */
        }
        /* The tool page keeps a suggestion panel that has to be rebuilt when the
         * program changes: the program's asset types and its policy decide which
         * tools are offered and which the gate would refuse. Same document, so a
         * storage event would never fire. */
        try {
            document.dispatchEvent(new CustomEvent("arsenal:program", { detail: detail || null }));
        } catch (error) {
            /* a browser without CustomEvent is not worth failing a scan over */
        }
    }

    function currentProgram() {
        try {
            return JSON.parse(sessionStorage.getItem("arsenalProgramDetail") || "null");
        } catch (error) {
            return null;
        }
    }

    /* Which program this request is for. One answer, from one place.
     *
     * The visible field is the truth when the page has one, and the selection
     * writes it (see rememberProgram). Reading the field first is what stops the
     * card, the panel and the run from disagreeing after a program change: a
     * field that is empty means "no program", which the gate refuses, instead of
     * falling back to whatever the previous program was. */
    function programField() {
        return document.getElementById("program-input") || document.getElementById("smartProgram");
    }

    function programHandle() {
        const field = programField();
        const selected = currentProgram();
        const stored = selected && selected.handle ? selected.handle : "";
        if (!field) {
            return stored;
        }
        const value = (field.value || "").trim();
        if (value) {
            return value;
        }
        /* A page loaded after the selection has an empty field and a stored
         * program: the stored one is the selection, so the field follows it here
         * too rather than reporting no program. When the selection is cleared,
         * the store is cleared first, so this cannot resurrect the old handle. */
        if (stored) {
            field.value = stored;
        }
        return stored;
    }

    function programSource() {
        const stored = sessionStorage.getItem(PROGRAM_SOURCE) || "";
        return stored.trim().toLowerCase() || "hackerone";
    }

    function assetFor(target) {
        const program = currentProgram();
        if (!program || !program.assets || !target) {
            return null;
        }
        const wanted = String(target).toLowerCase();
        let best = null;
        program.assets.forEach(function (asset) {
            const identifier = String(asset.asset_identifier || "").toLowerCase();
            if (!identifier) {
                return;
            }
            let hit = false;
            if (asset.asset_type === "WILDCARD") {
                const suffix = identifier.replace(/^\*\./, "");
                hit = wanted === suffix || wanted.endsWith("." + suffix);
            } else if (asset.asset_type === "URL") {
                hit = wanted === identifier || wanted.startsWith(identifier);
            } else {
                hit = wanted === identifier;
            }
            if (hit && (!best || identifier.length > String(best.asset_identifier).length)) {
                best = asset;
            }
        });
        return best;
    }

    function eligibilityText(asset) {
        const parts = [];
        if (asset.eligible_for_bounty === true) {
            parts.push("bounty eligible");
        } else if (asset.eligible_for_bounty === false) {
            parts.push("not bounty eligible");
        }
        if (asset.eligible_for_submission === true) {
            parts.push("submission eligible");
        } else if (asset.eligible_for_submission === false) {
            parts.push("not submission eligible");
        }
        if (asset.max_severity) {
            parts.push("max severity " + asset.max_severity);
        }
        return parts.join(", ");
    }

    function esc(text) {
        return String(text === null || text === undefined ? "" : text)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    /* One matcher for the search box, used by the rows and by the sentence an
     * empty list shows, so the sentence cannot describe a different set from
     * the one the rows came from. */
    const programMatchesQuery = function (program, query) {
        if (!query) {
            return true;
        }
        const name = String(program.name || "").toLowerCase();
        const handle = String(program.handle || "").toLowerCase();
        return name.indexOf(query) !== -1 || handle.indexOf(query) !== -1;
    };

    /* What an empty list says. A program the automation filter hides is present,
     * and "No program matches" reads as if it were not: that was the sentence
     * shown for a program whose policy is not stated about automated testing,
     * which is the one case where the reader most needs to be told the program is
     * there and what is standing between them and it. */
    const programEmptyMessage = function (programs, query, filterOn) {
        const searched = programs.filter(function (program) {
            return programMatchesQuery(program, query);
        });
        const hidden = filterOn
            ? searched.filter(function (program) {
                  return program.automation !== "permitted";
              })
            : [];
        if (!programs.length) {
            return "HackerOne returned no programs for this account.";
        }
        if (hidden.length) {
            const byBadge = {};
            hidden.forEach(function (program) {
                const state = program.automation || "not_stated";
                const label =
                    program.automation_label ||
                    "automation: " + String(state).replace(/_/g, " ");
                byBadge[label] = (byBadge[label] || 0) + 1;
            });
            const badges = Object.keys(byBadge)
                .sort()
                .map(function (label) {
                    return label + " (" + byBadge[label] + ")";
                })
                .join(", ");
            const handles = hidden
                .slice(0, 3)
                .map(function (program) {
                    return String(program.handle || "");
                })
                .join(", ");
            const more = hidden.length > 3 ? " and " + (hidden.length - 3) + " more" : "";
            const lead = query
                ? searched.length +
                  (searched.length === 1 ? " program matches " : " programs match ") +
                  esc(query)
                : searched.length +
                  (searched.length === 1 ? " program is" : " programs are") +
                  " in the list";
            return (
                lead +
                ", and the automation filter hides " +
                (hidden.length === searched.length
                    ? "all of them"
                    : hidden.length + " of them") +
                ": " +
                esc(handles) +
                more +
                " (" +
                esc(badges) +
                "). The filter shows only programs whose policy was read and permits " +
                "automation, so a program whose policy does not say so is hidden rather " +
                "than absent; opening a program reads its policy."
            );
        }
        return (
            "No program matches " +
            esc(query) +
            "." +
            (filterOn
                ? " The automation filter is on as well, and it shows only programs" +
                  " whose policy was read and permits automation."
                : "")
        );
    };

    function renderSettings(containerId) {
        const container = document.getElementById(containerId);
        if (!container) {
            return;
        }
        container.innerHTML =
            '<div class="h1-settings">' +
            '<h3>Arsenal API key</h3>' +
            '<p class="h1-hint">Required for every scan. This is this app\'s own key, ' +
            "not your HackerOne credentials, so a scan needs both. It stays in this " +
            'browser tab and is never stored on the server.</p>' +
            '<input type="password" id="arsenal-key-input" placeholder="Arsenal API key" autocomplete="off" />' +
            '<button type="button" id="arsenal-key-save">Save and check</button>' +
            '<button type="button" id="arsenal-key-clear">Clear</button>' +
            '<span id="arsenal-key-status" class="h1-status"></span>' +
            // What this key is allowed, in the holder's own words. It used to say
            // "Key accepted as <label>" and nothing else, which left the holder
            // unable to answer the one question a refusal raises: how much may I do.
            '<p class="h1-hint" id="arsenal-key-limits"></p>' +
            '<h3>HackerOne API credentials</h3>' +
            '<p class="h1-hint">Optional. With these, a scan is checked against the ' +
            "program's real structured scope before any tool runs, and the response says " +
            "<code>verified_hackerone</code>. They stay in this browser tab, are used once " +
            "per lookup, and are never stored on the server.</p>" +
            '<input type="text" id="h1-user" placeholder="HackerOne username (or org token identifier)" autocomplete="off" />' +
            '<input type="password" id="h1-token" placeholder="HackerOne API token" autocomplete="off" />' +
            '<p class="h1-hint">A researcher token uses your HackerOne username; an ' +
            "organization token uses the identifier from Organization Settings, " +
            "API Tokens. The token value is shown once, when it is created.</p>" +
            '<button type="button" id="h1-save">Save and check</button>' +
            '<button type="button" id="h1-clear">Clear</button>' +
            '<span id="h1-status" class="h1-status"></span>' +
            '<h3>HackerOne programs</h3>' +
            '<p class="h1-hint">The programs this HackerOne account can work on, ' +
            "read from HackerOne with the credentials above. Pick one to see its " +
            "real scope and its rules as the program wrote them.</p>" +
            '<div id="h1-programs">' +
            '<input type="text" id="h1-program-search" list="h1-program-options" ' +
            'placeholder="Search your programs" autocomplete="off" disabled />' +
            '<datalist id="h1-program-options"></datalist>' +
            '<label class="program-filter"><input type="checkbox" id="h1-only-permitted" /> ' +
            "Only programs where automation is permitted</label>" +
            '<p class="program-hint" id="h1-program-hint">A row says what the program\'s ' +
            "policy states about automated testing only once that policy has been read. " +
            "Opening a program reads it.</p>" +
            '<div class="program-list" id="h1-program-list"></div>' +
            '<span id="h1-programs-status" class="h1-status"></span>' +
            '<label class="h1-filter"><input type="checkbox" id="h1-allow-attested" /> ' +
            "Allow a scan HackerOne did not verify, recorded as attested</label>" +
            '<div id="h1-program-detail"></div>' +
            "</div>" +
            '<h3>Intigriti</h3>' +
            '<p class="h1-hint">Optional. With a personal access token, a scan can be ' +
            "checked against an Intigriti program and run under that program's own rules: " +
            "its requests per second, and the request header it requires. The token stays " +
            "in this browser tab, is used once per lookup, and is never stored on the server.</p>" +
            '<input type="password" id="int-token" placeholder="Intigriti personal access token" autocomplete="off" />' +
            '<input type="text" id="int-user" placeholder="Intigriti username (fills a program\'s required header)" autocomplete="off" />' +
            '<button type="button" id="int-save">Save and check</button>' +
            '<button type="button" id="int-clear">Clear</button>' +
            '<span id="int-status" class="h1-status"></span>' +
            '<h3>Intigriti programs</h3>' +
            '<p class="h1-hint">The programs this token can see. Pick one to see the rate ' +
            "and the required header the program publishes, so the rule a scan obeys is " +
            "visible before the scan runs.</p>" +
            '<div id="int-programs">' +
            '<input type="text" id="int-program-search" list="int-program-options" ' +
            'placeholder="Search your programs" autocomplete="off" disabled />' +
            '<datalist id="int-program-options"></datalist>' +
            '<span id="int-programs-status" class="h1-status"></span>' +
            '<div id="int-program-detail"></div>' +
            "</div>" +
            "</div>";

        const keyInput = document.getElementById("arsenal-key-input");
        const keyStatus = document.getElementById("arsenal-key-status");
        const userInput = document.getElementById("h1-user");
        const tokenInput = document.getElementById("h1-token");
        const h1Status = document.getElementById("h1-status");

        /* A timestamp a person reads: the day and the time, not an ISO string that
         * wraps in the middle of the token at a narrow width. */
        const whenShort = function (value) {
            const text = String(value || "");
            const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
            if (text.length < 10) { return text; }
            const month = months[Number(text.slice(5, 7)) - 1] || "";
            const day = String(Number(text.slice(8, 10)));
            if (text.length >= 16) {
                return text.slice(11, 16) + " UTC, " + day + " " + month;
            }
            return day + " " + month;
        };

        /* A wait, in words rather than seconds. "in 3h 12m" answers the question a
         * number of seconds makes the reader do arithmetic for. */
        const humanWait = function (seconds) {
            const total = Math.max(0, Math.round(Number(seconds) || 0));
            const hours = Math.floor(total / 3600);
            const minutes = Math.floor((total % 3600) / 60);
            if (hours && minutes) { return hours + "h " + minutes + "m"; }
            if (hours) { return hours + "h"; }
            if (minutes) { return minutes + "m"; }
            return total + "s";
        };

        /* The numbers this key runs under, as the server reports them. One line,
         * because a holder needs the ceiling, what is left and when it resets, and
         * nothing else on this page competes with it. */
        const limitsSentence = function (result) {
            if (!result || !result.rate_limit_per_minute) {
                return "";
            }
            const parts = [];
            parts.push((result.plan_label || result.plan || "plan") + ": " +
                result.rate_limit_per_minute + " requests a minute");
            parts.push(result.daily_quota + " costly operations a day");
            parts.push(result.max_concurrency === 1
                ? "one at a time" : result.max_concurrency + " at a time");
            const quota = result.quota || null;
            if (quota) {
                parts.push(quota.remaining + " of " + quota.limit + " left today");
                parts.push("resets " + whenShort(quota.resets_at) + ", in " +
                    humanWait(quota.resets_in_seconds));
            }
            parts.push(result.key_expires_at
                ? "expires " + whenShort(result.key_expires_at) : "no expiry");
            if (result.limits_source === "exception" && result.limits_expires_at) {
                parts.push("temporary exception until " + whenShort(result.limits_expires_at));
            }
            return "This key: " + parts.join(" \u00b7 ") + ".";
        };

        const paintLimits = function (result) {
            const line = document.getElementById("arsenal-key-limits");
            if (!line) { return; }
            line.textContent = limitsSentence(result);
        };

        /* Ask the server what this key is allowed, without spending anything: the
         * sign-in check is a cheap route, so it is not counted against the quota. */
        const refreshLimits = async function () {
            const key = sessionStorage.getItem(KEY) || "";
            if (!key) { paintLimits(null); return; }
            try {
                const response = await fetch("/api/whoami", { headers: { "X-Arsenal-Key": key } });
                if (!response.ok) { return; }
                const body = await response.json();
                paintLimits(body && body.result);
            } catch (error) {
                /* the check above already reports an unreachable server */
            }
        };

        const showKeyState = function () {
            if (!hasKey()) {
                paint(keyStatus, {
                    state: "idle",
                    message: "not set: a scan will be refused until you add it"
                });
                return;
            }
            paint(
                keyStatus,
                readCheck(KEY_STATE) || {
                    state: "warn",
                    message: "! saved in this tab, not checked yet. Save and check to confirm it."
                }
            );
            refreshLimits();
        };

        const showHackeroneState = function () {
            const creds = hackeroneCredentials();
            if (!creds.username || !creds.token) {
                paint(h1Status, {
                    state: "idle",
                    message: "not set: scans will not be verified by HackerOne"
                });
                return;
            }
            paint(
                h1Status,
                readCheck(H1_STATE) || {
                    state: "warn",
                    message: "! saved in this tab, not checked yet. Save and check to confirm it."
                }
            );
        };

        document.getElementById("arsenal-key-save").addEventListener("click", async function () {
            const typed = (keyInput.value || "").trim();
            if (!typed) {
                paint(keyStatus, bad("Enter a key first."));
                return;
            }
            paint(keyStatus, { state: "checking", message: "checking the key..." });
            let response;
            try {
                response = await fetch("/api/whoami", { headers: { "X-Arsenal-Key": typed } });
            } catch (error) {
                setKey(typed);
                keyInput.value = "";
                const check = warn("Could not reach the server to check this key. Saved for this tab anyway.");
                writeCheck(KEY_STATE, check);
                paint(keyStatus, check);
                return;
            }
            if (response.ok) {
                let data = {};
                try {
                    data = await response.json();
                } catch (error) {
                    data = {};
                }
                const label = (data.result && data.result.key_label) || "";
                setKey(typed);
                keyInput.value = "";
                const check = ok("Key accepted" + (label ? " as " + label : "") + ".");
                writeCheck(KEY_STATE, check);
                paint(keyStatus, check);
                paintLimits(data.result);
                /* Other boxes on the page read the same key from this tab, and
                 * one of them may have been refused a moment ago. Telling them
                 * the key has arrived is what clears a message that is now a
                 * lie: the session box was blaming a key that is now saved. */
                try {
                    window.dispatchEvent(
                        new CustomEvent("arsenal:key-saved", { detail: { label: label } })
                    );
                } catch (error) {
                    /* an old browser without CustomEvent is not a reason to fail */
                }
                return;
            }
            clearKey();
            writeCheck(KEY_STATE, null);
            keyInput.value = "";
            paint(
                keyStatus,
                response.status === 401
                    ? bad("That key was refused: unknown or revoked. Nothing was saved.")
                    : bad("The check failed (HTTP " + response.status + "). Nothing was saved.")
            );
        });

        document.getElementById("arsenal-key-clear").addEventListener("click", function () {
            clearKey();
            writeCheck(KEY_STATE, null);
            keyInput.value = "";
            paintLimits(null);
            showKeyState();
        });

        document.getElementById("h1-save").addEventListener("click", async function () {
            const username = (userInput.value || "").trim();
            const token = (tokenInput.value || "").trim();
            if (!username || !token) {
                paint(h1Status, bad("Enter both the HackerOne username and the token."));
                return;
            }
            const key = sessionStorage.getItem(KEY) || "";
            if (!key) {
                paint(h1Status, bad("Save the Arsenal API key first: the check needs it."));
                return;
            }
            paint(h1Status, { state: "checking", message: "asking HackerOne who these belong to..." });
            let response;
            try {
                response = await fetch("/api/hackerone/check", {
                    method: "POST",
                    headers: {
                        "X-Arsenal-Key": key,
                        "X-HackerOne-Username": username,
                        "X-HackerOne-Token": token
                    }
                });
            } catch (error) {
                setHackeroneCredentials(username, token);
                tokenInput.value = "";
                const check = warn("Could not reach HackerOne to check these. Saved for this tab anyway.");
                writeCheck(H1_STATE, check);
                paint(h1Status, check);
                return;
            }
            if (response.status === 401) {
                paint(h1Status, bad("The Arsenal API key was refused, so the HackerOne check could not run."));
                return;
            }
            if (response.status !== 200) {
                let reason = "";
                try {
                    const body = await response.json();
                    reason = (body && body.error && body.error.message) || "";
                } catch (error) {
                    reason = "";
                }
                setHackeroneCredentials(username, token);
                tokenInput.value = "";
                const check = warn(
                    reason
                        ? reason + " Saved for this tab anyway."
                        : "Could not check with HackerOne right now (HTTP " +
                              response.status +
                              "). Saved for this tab anyway."
                );
                writeCheck(H1_STATE, check);
                paint(h1Status, check);
                return;
            }
            let data = {};
            try {
                data = await response.json();
            } catch (error) {
                data = {};
            }
            const result = data.result || {};
            if (result.ok) {
                setHackeroneCredentials(username, token);
                tokenInput.value = "";
                const check = ok("HackerOne accepted the credentials as " + (result.username || username) + ".");
                writeCheck(H1_STATE, check);
                paint(h1Status, check);
                loadPrograms();
                return;
            }
            clearHackeroneCredentials();
            writeCheck(H1_STATE, null);
            // Keep the identifier in the field and drop only the secret. The pair
            // was refused, and usually one half of it is right: clearing both
            // makes a wrong token look like a wrong everything, and he has to
            // re-paste the identifier he already had.
            tokenInput.value = "";
            tokenInput.focus();
            paint(
                h1Status,
                bad((result.message || "HackerOne refused these credentials.") + " Nothing was saved.")
            );
        });

        document.getElementById("h1-clear").addEventListener("click", function () {
            clearHackeroneCredentials();
            writeCheck(H1_STATE, null);
            userInput.value = "";
            tokenInput.value = "";
            showHackeroneState();
            rememberProgram(null);
            programOptions.innerHTML = "";
            programDetail.innerHTML = "";
            loadPrograms();
        });

        const allowAttested = document.getElementById("h1-allow-attested");
        if (allowAttested) {
            allowAttested.checked = attestedAllowed();
            allowAttested.addEventListener("change", function () {
                if (allowAttested.checked) {
                    sessionStorage.setItem(ALLOW_ATTESTED, "1");
                } else {
                    sessionStorage.removeItem(ALLOW_ATTESTED);
                }
                /* This switch decides whether the run gate accepts a target with
                 * no HackerOne scope behind it, so the suggestion panel has to
                 * ask again: a refusal recorded before the toggle is stale. */
                try {
                    document.dispatchEvent(
                        new CustomEvent("arsenal:attested", { detail: allowAttested.checked })
                    );
                } catch (error) {
                    /* a browser without CustomEvent is not worth failing a scan over */
                }
            });
        }

        repaintKeyState = showKeyState;
        showKeyState();
        showHackeroneState();

        /* ---------------- programs: the account's real memberships ---------- */
        const programSearch = document.getElementById("h1-program-search");
        const programOptions = document.getElementById("h1-program-options");
        const programsStatus = document.getElementById("h1-programs-status");
        const programDetail = document.getElementById("h1-program-detail");

        const programHeaders = function () {
            const creds = hackeroneCredentials();
            const headers = { "X-Arsenal-Key": sessionStorage.getItem(KEY) || "" };
            if (creds.username && creds.token) {
                headers["X-HackerOne-Username"] = creds.username;
                headers["X-HackerOne-Token"] = creds.token;
            }
            return headers;
        };

        const loadPrograms = async function () {
            const creds = hackeroneCredentials();
            if (!creds.username || !creds.token) {
                programSearch.disabled = true;
                programOptions.innerHTML = "";
                programDetail.innerHTML = "";
                paint(programsStatus, {
                    state: "idle",
                    message: "save HackerOne credentials above to list your programs"
                });
                return;
            }
            programSearch.disabled = true;
            paint(programsStatus, { state: "checking", message: "reading your programs from HackerOne..." });
            let response;
            try {
                response = await fetch("/api/hackerone/programs", { headers: programHeaders() });
            } catch (error) {
                paint(programsStatus, warn("Could not reach the server to list programs."));
                return;
            }
            let data = {};
            try {
                data = await response.json();
            } catch (error) {
                data = {};
            }
            if (!response.ok) {
                const reason = (data.error && data.error.detail && data.error.detail.reason) || "";
                const message = (data.error && data.error.message) || "HTTP " + response.status;
                paint(
                    programsStatus,
                    bad(
                        "HackerOne could not list programs: " +
                            message +
                            (reason ? " [" + reason + "]" : "")
                    )
                );
                return;
            }
            const result = data.result || {};
            const programs = result.programs || [];
            if (!programs.length) {
                const keys = (result.response_keys || []).join(", ") || "none";
                const itemKeys = (result.attribute_keys || []).join(", ") || "none";
                paint(
                    programsStatus,
                    warn(
                        "HackerOne returned no programs for this account. Response keys: " +
                            keys +
                            ". Program field names it sent: " +
                            itemKeys +
                            "."
                    )
                );
                programSearch.disabled = true;
                return;
            }
            knownHandles = programs
                .map(function (program) {
                    return String(program.handle || "").toLowerCase();
                })
                .filter(function (handle) {
                    return Boolean(handle);
                });
            programOptions.innerHTML = programs
                .map(function (program) {
                    const label = (program.name || program.handle) + " (" + program.handle + ")";
                    return '<option value="' + esc(program.handle) + '">' + esc(label) + "</option>";
                })
                .join("");
            programSearch.disabled = false;
            allPrograms = programs;
            renderProgramList();
            const shown = programs
                .slice(0, 6)
                .map(function (program) {
                    return program.handle;
                })
                .join(", ");
            paint(
                programsStatus,
                ok(
                    programs.length +
                        (programs.length === 1 ? " program" : " programs") +
                        " available: " +
                        shown +
                        (programs.length > 6 ? ", ..." : "") +
                        (result.truncated
                            ? " - the list stops at " +
                              programs.length +
                              ", and there are more than this"
                            : "")
                )
            );
        };

        /* The list carries the automation answer so a program does not have to be
         * opened to learn it. A row is badged only from a policy this deployment
         * read and cached; the rest say "not stated", and the hint above the list
         * says that opening a program is what reads its policy. */
        let knownHandles = [];
        let allPrograms = [];

        const badgeClass = function (state) {
            if (state === "permitted") {
                return "program-badge program-badge-permitted";
            }
            if (state === "forbidden") {
                return "program-badge program-badge-forbidden";
            }
            return "program-badge program-badge-not-stated";
        };

        const renderProgramList = function () {
            const list = document.getElementById("h1-program-list");
            if (!list) {
                return;
            }
            const onlyPermitted = document.getElementById("h1-only-permitted");
            const filterOn = Boolean(onlyPermitted && onlyPermitted.checked);
            const query = (programSearch.value || "").trim().toLowerCase();
            const rows = allPrograms.filter(function (program) {
                if (!programMatchesQuery(program, query)) {
                    return false;
                }
                return !filterOn || program.automation === "permitted";
            });
            if (!rows.length) {
                list.innerHTML =
                    '<p class="program-empty">' +
                    esc(programEmptyMessage(allPrograms, query, filterOn)) +
                    "</p>";
                return;
            }
            list.innerHTML = rows
                .map(function (program) {
                    const handle = String(program.handle || "");
                    const label = program.name || handle;
                    const state = program.automation || "not_stated";
                    const text =
                        program.automation_label ||
                        "automation: " + String(state).replace(/_/g, " ");
                    return (
                        '<button type="button" class="program-row" data-handle="' +
                        esc(handle) +
                        '">' +
                        '<span class="program-name">' +
                        esc(label) +
                        "</span>" +
                        '<span class="program-handle">' +
                        esc(handle) +
                        "</span>" +
                        '<span class="' +
                        badgeClass(state) +
                        '">' +
                        esc(text) +
                        "</span>" +
                        "</button>"
                    );
                })
                .join("");
            Array.prototype.forEach.call(list.querySelectorAll(".program-row"), function (row) {
                row.addEventListener("click", function () {
                    programSearch.value = row.getAttribute("data-handle") || "";
                    programSearch.dispatchEvent(new Event("change"));
                });
            });
        };

        const countAssets = function (detail) {
            const assets = detail.assets || [];
            const bounty = assets.filter(function (asset) {
                return asset.eligible_for_bounty === true;
            }).length;
            /* The server's own counts, from the parse the run gate uses. Without
             * them (an older payload) the raw list is all there is, and the card
             * says so by falling back rather than inventing a breakdown. */
            const counts = detail.scope_counts || null;
            const unmatchable = counts
                ? Object.keys(counts.unmatchable || {}).reduce(function (sum, key) {
                      return sum + counts.unmatchable[key];
                  }, 0)
                : 0;
            const total = counts && typeof counts.total === "number" ? counts.total : assets.length;
            return {
                total: total,
                bounty: bounty,
                other: total - bounty,
                matchable: counts ? counts.matchable : null,
                unmatchable: counts ? unmatchable : null,
                excluded: counts ? counts.excluded : null
            };
        };

        const assetRow = function (asset) {
            const eligibility = eligibilityText(asset);
            const instruction = asset.instruction
                ? '<div class="h1-instruction">' + esc(asset.instruction) + "</div>"
                : "";
            return (
                '<tr data-bounty="' +
                (asset.eligible_for_bounty === true ? "yes" : "no") +
                '"><td><code>' +
                esc(asset.asset_identifier) +
                "</code></td><td>" +
                esc(asset.asset_type || "") +
                "</td><td>" +
                esc(eligibility) +
                instruction +
                "</td></tr>"
            );
        };

        /* The pre-scan brief: what the program's policy says, quoted, with the
         * matched phrase behind every line. Each line repeats the program's own
         * words; "not stated" means the policy text did not say, and is never a
         * permission. The app's own verdict is shown as the app's, separately. */
        const briefQuote = function (entry) {
            const phrase = entry.phrase
                ? '<p class="h1-hint">Matched: "' + esc(entry.phrase) + '"</p>'
                : "";
            // Every line says which part of the policy it came from. A profile
            // field carries its own section, so the reader can go and check it.
            const where = entry.section
                ? 'In "' + esc(entry.section) + '".'
                : "In the " + esc(entry.source || "policy") + ".";
            return (
                phrase +
                '<p class="h1-quote">"' + esc(entry.quote) + '"</p>' +
                '<p class="h1-hint">' + where + "</p>"
            );
        };

        const briefLine = function (item) {
            const label = esc(item.label || "");
            // A field the policy does not state keeps the note that says what the
            // policy does say instead, so "not stated" is never a bare blank.
            const note = item.note ? '<p class="h1-hint">' + esc(item.note) + "</p>" : "";
            if (!item.quotes || !item.quotes.length) {
                return (
                    '<p class="h1-brief-line h1-brief-none">' +
                    label +
                    ": " +
                    esc(item.headline || "not stated") +
                    "</p>" +
                    note
                );
            }
            return (
                '<details class="h1-brief-line' +
                (item.prominent ? " h1-brief-must" : "") +
                '"' +
                (item.open ? " open" : "") +
                ">" +
                "<summary>" +
                label +
                ": " +
                esc(item.headline || "") +
                "</summary>" +
                item.quotes.map(briefQuote).join("") +
                note +
                "</details>"
            );
        };

        /* A profile field the generic card had no place for: a fixed payout, an
         * eligibility exception, an asset family or a rule that crosses assets.
         * Each one carries its own quote and section. */
        const profileQuote = function (quote, section) {
            if (!quote) {
                return "";
            }
            return (
                '<p class="h1-quote">"' + esc(quote) + '"</p>' +
                '<p class="h1-hint">' +
                (section ? 'In "' + esc(section) + '".' : "In the policy.") +
                "</p>"
            );
        };

        const profileBlock = function (title, rows) {
            if (!rows || !rows.length) {
                return "";
            }
            return (
                '<details class="h1-brief-line h1-profile"><summary>' +
                esc(title) +
                " (" + rows.length + ")</summary>" +
                rows.join("") +
                "</details>"
            );
        };

        const briefCard = function (detail) {
            const brief = detail.brief || null;
            if (!brief) {
                return "";
            }
            const parts = ['<div class="h1-brief">'];
            parts.push(
                '<p class="h1-brief-title">Before you run anything: what this program\'s policy says</p>'
            );
            if (brief.status !== "ok") {
                parts.push(
                    '<p class="h1-brief-out">\u2717 ' +
                        esc(brief.message || "The program policy could not be read.") +
                        "</p>"
                );
                // A profile-only card carries fields, read from the policy as it
                // was published. An unavailable one carries none, and saying so
                // is the whole card.
                if (brief.status !== "profile_only") {
                    parts.push('<p class="h1-hint">' + esc(brief.disclaimer || "") + "</p></div>");
                    return parts.join("");
                }
            }
            const items = brief.items || [];
            const hasQuotes = function (item) {
                return !!(item.quotes && item.quotes.length);
            };
            const must = items.filter(function (item) {
                return item.prominent && hasQuotes(item);
            });
            const rest = items.filter(function (item) {
                return must.indexOf(item) === -1;
            });
            if (must.length) {
                parts.push('<p class="h1-brief-sub">Required before you test</p>');
                must.forEach(function (item) {
                    parts.push(briefLine(item));
                });
            }
            rest.forEach(function (item) {
                parts.push(briefLine(item));
            });

            const profile = brief.profile || null;
            if (profile && profile.name) {
                const read = profile.fetched_at
                    ? "read " + esc(String(profile.fetched_at).slice(0, 10))
                    : "read earlier";
                parts.push(
                    '<p class="h1-brief-sub">Program profile: ' +
                        esc(profile.name) +
                        (profile.handle ? " (" + esc(profile.handle) + ")" : "") +
                        ", " + read + "</p>"
                );
                (profile.notes || []).forEach(function (note) {
                    parts.push('<p class="h1-hint">' + esc(note) + "</p>");
                });
            }
            // One line says the posture is not current. The attestation note below
            // already says the policy changed, dates it and says the run is
            // recorded as attested, so the stale warning would repeat it.
            const attestedPosture = brief.gate && brief.gate.attestation_note;
            if (brief.profile_stale) {
                if (!attestedPosture) {
                    parts.push('<p class="h1-brief-out">! ' + esc(brief.profile_stale) + "</p>");
                }
            } else if (brief.posture_note) {
                // The other way a posture is not current: the policy could not be
                // read at all.
                parts.push('<p class="h1-brief-out">! ' + esc(brief.posture_note) + "</p>");
            }

            const gate = brief.gate || null;
            const automated =
                items.filter(function (item) {
                    return item.id === "automated_scanning";
                })[0] || {};
            if (gate && gate.status === "blocked") {
                // The refusal is always said. The sentence behind it is shown once:
                // when the policy line above already quotes it, it is not repeated.
                const sameQuote =
                    automated.quote && gate.quote && automated.quote === gate.quote;
                parts.push(
                    '<p class="h1-brief-out">! This app will refuse a run under this program' +
                        (gate.reason ? " [" + esc(gate.reason) + "]" : "") +
                        (gate.phrase && !sameQuote
                            ? ': its rule check matched "' + esc(gate.phrase) + '".</p>'
                            : ".</p>") +
                        (gate.quote && !sameQuote
                            ? '<p class="h1-quote">"' + esc(gate.quote) + '"</p>'
                            : "")
                );
                if (gate.decided_by === "profile") {
                    parts.push(
                        '<p class="h1-hint">This verdict comes from the program profile, not the ' +
                            "generic keyword rules" +
                            (gate.overridden && gate.overridden.length
                                ? " (which would have said otherwise: " +
                                  esc(gate.overridden.map(function (m) {
                                      return m.category || m.id || "a match";
                                  }).join(", ")) +
                                  ")"
                                : "") +
                            ".</p>"
                    );
                }
            } else if (gate && gate.status === "allowed") {
                if (gate.decided_by === "profile") {
                    parts.push(
                        '<p class="h1-hint">This verdict comes from the program profile' +
                            (gate.needs_validation
                                ? ", and the profile says automated findings have to be validated before they are reported"
                                : "") +
                            ".</p>"
                    );
                } else {
                    parts.push(
                        '<p class="h1-hint">This app\'s own rule check found nothing in this ' +
                            "policy that refuses a run. That is the app's check, not the " +
                            "program's permission.</p>"
                    );
                }
            }

            // A permission that may no longer hold: the run needs the caller to
            // accept the last reading, and the card says so in one line.
            if (gate && gate.attestation_note) {
                parts.push('<p class="h1-brief-out">! ' + esc(gate.attestation_note) + "</p>");
            }

            // A profile resolves the differences one generic reading cannot see:
            // flat payouts, the grey areas the program explicitly allows, the
            // asset family, and the rules that cross assets.
            const payouts = brief.fixed_payouts || [];
            parts.push(
                profileBlock(
                    "Fixed payouts this program names",
                    payouts.map(function (entry) {
                        const amount =
                            entry.amount_usd != null
                                ? "$" + esc(String(entry.amount_usd)) + (entry.cap ? " cap" : " fixed")
                                : "";
                        return (
                            '<div class="h1-profile-row"><p class="h1-brief-line h1-brief-none">' +
                            esc(entry.category || "") +
                            (amount ? " — " + amount : "") +
                            "</p>" +
                            (entry.conditions || [])
                                .map(function (condition) {
                                    return '<p class="h1-hint">' + esc(condition) + "</p>";
                                })
                                .join("") +
                            profileQuote(entry.quote, entry.section) +
                            "</div>"
                        );
                    })
                )
            );

            const exceptions = brief.eligibility_exceptions || [];
            parts.push(
                profileBlock(
                    "Grey areas this program explicitly allows",
                    exceptions.map(function (entry) {
                        return (
                            '<div class="h1-profile-row"><p class="h1-brief-line h1-brief-none">' +
                            esc(entry.case || "") +
                            "</p>" +
                            profileQuote(entry.quote, entry.section) +
                            "</div>"
                        );
                    })
                )
            );

            const families = brief.asset_families || [];
            parts.push(
                profileBlock(
                    "Asset families",
                    families.map(function (entry) {
                        return (
                            '<div class="h1-profile-row"><p class="h1-brief-line h1-brief-none">' +
                            esc(entry.name || "") +
                            "</p>" +
                            (entry.assets || [])
                                .map(function (asset) {
                                    return '<p class="h1-hint"><code>' + esc(asset) + "</code></p>";
                                })
                                .join("") +
                            profileQuote(entry.quote, entry.section) +
                            "</div>"
                        );
                    })
                )
            );

            const crossRules = brief.cross_asset_rules || [];
            parts.push(
                profileBlock(
                    "Rules that cross assets",
                    crossRules.map(function (entry) {
                        return (
                            '<div class="h1-profile-row"><p class="h1-brief-line h1-brief-none">' +
                            esc(entry.rule || "") +
                            "</p>" +
                            profileQuote(entry.quote, entry.section) +
                            "</div>"
                        );
                    })
                )
            );

            const classes = brief.finding_classes || [];
            if (classes.length) {
                parts.push(
                    '<details class="h1-brief-line"><summary>Finding classes the policy ' +
                        "closes or excludes (" +
                        classes.length +
                        ")</summary>" +
                        classes.map(briefQuote).join("") +
                        "</details>"
                );
            }
            const others = brief.other_requirements || [];
            if (others.length) {
                parts.push(
                    '<details class="h1-brief-line"><summary>Other hard requirements (' +
                        others.length +
                        ")</summary>" +
                        others.map(briefQuote).join("") +
                        (brief.requirement_overflow
                            ? '<p class="h1-hint">More in the full policy below.</p>'
                            : "") +
                        "</details>"
                );
            }
            if (brief.truncated) {
                parts.push(
                    '<p class="h1-brief-out">! The policy was longer than this app fetched, ' +
                        "so this card may be missing a rule. Read the full policy below.</p>"
                );
            }
            if (brief.asset_instruction_count) {
                parts.push(
                    '<p class="h1-hint">' +
                        esc(String(brief.asset_instruction_count)) +
                        " asset instruction(s) also apply. They are shown beside their " +
                        "assets above, and the run gate checks them.</p>"
                );
            }
            parts.push('<p class="h1-hint">' + esc(brief.disclaimer || "") + "</p>");
            parts.push("</div>");
            return parts.join("");
        };

        const renderProgramDetail = function (detail) {
            if (!detail) {
                programDetail.innerHTML = "";
                return;
            }
            const counts = countAssets(detail);
            const parts = [];

            const header = [];
            if (detail.name) {
                header.push(esc(detail.name));
            }
            if (detail.handle) {
                header.push("<code>" + esc(detail.handle) + "</code>");
            }
            if (detail.offers_bounties === true) {
                header.push("pays bounties");
            } else if (detail.offers_bounties === false) {
                header.push("no bounties");
            }
            parts.push('<p class="h1-program-title">' + header.join(" \u00b7 ") + "</p>");
            const briefHtml = briefCard(detail);
            if (briefHtml) {
                parts.push(briefHtml);
            }
            const rules = detail.rules || null;
            if (rules && !briefHtml) {
                let line = "";
                if (rules.status === "blocked") {
                    const match = (rules.matches || [])[0] || {};
                    line =
                        '<details class="h1-scope-block h1-rule"><summary class="h1-out">' +
                        "\u2717 This program forbids automated scanning" +
                        "</summary>" +
                        '<p class="h1-hint">Matched: "' +
                        esc(match.phrase || "") +
                        '" in the ' +
                        esc(match.source || "policy") +
                        ".</p>" +
                        '<p class="h1-quote">"' +
                        esc(match.sentence || "") +
                        '"</p>' +
                        '<p class="h1-hint">A scan of this program will be refused, so nothing ' +
                        "here can be reported as automated output.</p></details>";
                } else if (rules.status === "unknown") {
                    line =
                        '<p class="h1-hint h1-rule">! Could not check this program\'s rules: ' +
                        "HackerOne sent no policy text. A scan will be refused until it does.</p>";
                } else {
                    line =
                        '<p class="h1-hint h1-rule">\u2713 Automated scanning is allowed by this ' +
                        "program's rules.</p>";
                }
                parts.push(line);
            }



            const detailStatus = Number(detail.details_status || 0);
            if (detail.details_source === "list" && detailStatus >= 200 && detailStatus < 300) {
                const keys = (detail.details_response_keys || []).join(", ") || "none";
                parts.push(
                    '<p class="h1-hint">HackerOne answered ' +
                        esc(String(detailStatus)) +
                        " but the response carried no program record this page could read " +
                        "(response keys: " +
                        esc(keys) +
                        "). Name, state and policy below come from the program list.</p>"
                );
            } else if (detail.details_source === "list") {
                parts.push(
                    '<p class="h1-hint">Name, state and policy come from the program list, ' +
                        "because HackerOne's single-program call failed" +
                        (detailStatus ? " with status " + esc(String(detailStatus)) : "") +
                        ". The scope below loaded normally.</p>"
                );
            } else if (detail.details_available === false) {
                parts.push(
                    '<p class="h1-hint">HackerOne did not return this program\'s own ' +
                        "record (name, state, policy" +
                        (detail.details_status ? ", the call answered " + esc(String(detail.details_status)) : "") +
                        "), but its scope loaded, so the assets below are the ones a scan " +
                        "is checked against.</p>"
                );
            }

            if (counts.total) {
                const summary =
                    counts.total +
                    (counts.total === 1 ? " asset" : " assets") +
                    ", " +
                    counts.bounty +
                    " bounty eligible, " +
                    counts.other +
                    " not";
                const rows = detail.assets.map(assetRow).join("");
                parts.push(
                    '<details class="h1-scope-block"><summary>' +
                        esc(summary) +
                        "</summary>" +
                        '<label class="h1-filter"><input type="checkbox" id="h1-bounty-only" checked /> ' +
                        "bounty eligible only</label>" +
                        '<table class="h1-scope"><thead><tr><th>Asset</th><th>Type</th>' +
                        "<th>Eligibility</th></tr></thead><tbody>" +
                        rows +
                        "</tbody></table></details>"
                );
            } else {
                const keys = (detail.asset_keys || []).join(", ") || "none";
                parts.push(
                    '<p class="h1-hint">HackerOne returned no structured scope for this ' +
                        "program. Asset field names it sent: " +
                        esc(keys) +
                        ".</p>"
                );
            }

            const exclusions = detail.exclusions || [];
            if (exclusions.length) {
                const list = exclusions
                    .map(function (exclusion) {
                        const label =
                            exclusion.asset_identifier || exclusion.description || JSON.stringify(exclusion);
                        return "<li><code>" + esc(label) + "</code></li>";
                    })
                    .join("");
                parts.push(
                    '<details class="h1-scope-block"><summary class="h1-out">' +
                        exclusions.length +
                        " out of scope</summary><ul class=\"h1-exclusions\">" +
                        list +
                        "</ul></details>"
                );
            }

            if (detail.policy) {
                parts.push(
                    '<details class="h1-scope-block"><summary>Program policy</summary>' +
                        '<p class="h1-hint">As the program wrote it. Prose, not parsed.</p>' +
                        '<pre class="h1-policy">' +
                        esc(detail.policy) +
                        "</pre>" +
                        (detail.policy_truncated
                            ? '<p class="h1-hint">Truncated for display.</p>'
                            : "") +
                        "</details>"
                );
            } else if (detail.details_available === false) {
                parts.push(
                    '<p class="h1-hint">The policy could not be read: HackerOne did not ' +
                        "return the program record. This is a failed call, not a program " +
                        "without a policy.</p>"
                );
            } else {
                parts.push(
                    '<p class="h1-hint">This program did not publish a policy.</p>'
                );
            }
            parts.push(
                '<p class="h1-hint">Findings come from the tool you run, not from HackerOne. ' +
                    "The scope above is what a scan of a target in this program is checked against.</p>"
            );
            programDetail.innerHTML = parts.join("");

            const toggle = document.getElementById("h1-bounty-only");
            if (toggle) {
                const apply = function () {
                    const rows = programDetail.querySelectorAll("table.h1-scope tbody tr");
                    Array.prototype.forEach.call(rows, function (row) {
                        const eligible = row.getAttribute("data-bounty") === "yes";
                        row.style.display = toggle.checked && !eligible ? "none" : "";
                    });
                };
                toggle.addEventListener("change", apply);
                apply();
            }
        };

        programSearch.addEventListener("input", function () {
            renderProgramList();
        });
        const onlyPermittedToggle = document.getElementById("h1-only-permitted");
        if (onlyPermittedToggle) {
            onlyPermittedToggle.addEventListener("change", function () {
                renderProgramList();
            });
        }
        programSearch.addEventListener("change", async function () {
            const handle = (programSearch.value || "").trim();
            if (!handle) {
                return;
            }
            if (knownHandles.length && knownHandles.indexOf(handle.toLowerCase()) === -1) {
                paint(
                    programsStatus,
                    warn("Pick one of your programs from the list. '" + handle + "' is not one of them.")
                );
                return;
            }
            rememberProgram(null);
            programDetail.innerHTML = "";
            paint(programsStatus, { state: "checking", message: "reading " + handle + "..." });
            let response;
            try {
                response = await fetch(
                    "/api/hackerone/programs/" + encodeURIComponent(handle) + "/scope",
                    { headers: programHeaders() }
                );
            } catch (error) {
                paint(programsStatus, warn("Could not reach the server for that program."));
                return;
            }
            let data = {};
            try {
                data = await response.json();
            } catch (error) {
                data = {};
            }
            if (!response.ok) {
                const reason = (data.error && data.error.detail && data.error.detail.reason) || "";
                const message = (data.error && data.error.message) || "HTTP " + response.status;
                programDetail.innerHTML = "";
                paint(
                    programsStatus,
                    bad("HackerOne could not open " + handle + ": " + message + (reason ? " [" + reason + "]" : ""))
                );
                return;
            }
            const detail = data.result || {};
            rememberProgram(detail);
            renderProgramDetail(detail);
            const counts = countAssets(detail);
            paint(
                programsStatus,
                ok(
                    handle +
                        ": " +
                        counts.total +
                        (counts.total === 1 ? " asset" : " assets") +
                        (counts.bounty ? " (" + counts.bounty + " bounty eligible)" : "") +
                        (counts.matchable === null
                            ? ""
                            : "; " +
                              counts.matchable +
                              " matchable by a host scan, " +
                              counts.unmatchable +
                              " not, " +
                              counts.excluded +
                              " out of scope")
                )
            );
        });

        loadPrograms();

        /* ---- Intigriti ---------------------------------------------------
         * The same shape as the HackerOne block, with the two things HackerOne
         * does not need. The check says which of the documented authentication
         * schemes the API accepted, because Intigriti's own pages describe more
         * than one and "it did not fail" is not an answer. And a selected
         * program shows the rate and the required header it publishes, because
         * running under the program's own numbers is the reason this source is
         * here at all. */
        const intTokenInput = document.getElementById("int-token");
        const intUserInput = document.getElementById("int-user");
        const intStatus = document.getElementById("int-status");
        const intSearch = document.getElementById("int-program-search");
        const intOptions = document.getElementById("int-program-options");
        const intProgramsStatus = document.getElementById("int-programs-status");
        const intDetail = document.getElementById("int-program-detail");
        let intigritiIndex = {};

        /* What each scheme means in words. The names are the engine's
         * (engine.intigriti_api.AUTH_SCHEMES), and an unknown one is shown as
         * it came rather than dressed up. */
        const INT_SCHEMES = {
            bearer: "a Bearer token",
            basic_pair: "HTTP Basic, the token as both username and password",
            basic_token: "HTTP Basic, the token as the username with no password"
        };

        const intHeaders = function () {
            const creds = intigritiCredentials();
            const headers = { "X-Arsenal-Key": sessionStorage.getItem(KEY) || "" };
            if (creds.token) {
                headers["X-Intigriti-Token"] = creds.token;
            }
            if (creds.username) {
                headers["X-Intigriti-Username"] = creds.username;
            }
            return headers;
        };

        const showIntigritiState = function () {
            const creds = intigritiCredentials();
            if (!creds.token) {
                paint(intStatus, {
                    state: "idle",
                    message: "not set: a scan will not be checked against an Intigriti program"
                });
                return;
            }
            paint(
                intStatus,
                readCheck(INT_STATE) || {
                    state: "warn",
                    message: "! saved in this tab, not checked yet. Save and check to confirm it."
                }
            );
        };

        document.getElementById("int-save").addEventListener("click", async function () {
            const token = (intTokenInput.value || "").trim();
            const username = (intUserInput.value || "").trim();
            if (!token) {
                paint(intStatus, bad("Enter the Intigriti personal access token."));
                return;
            }
            const key = sessionStorage.getItem(KEY) || "";
            if (!key) {
                paint(intStatus, bad("Save the Arsenal API key first: the check needs it."));
                return;
            }
            paint(intStatus, { state: "checking", message: "asking Intigriti whether this token is real..." });
            let response;
            try {
                response = await fetch("/api/intigriti/check", { headers: intHeaders() });
            } catch (error) {
                setIntigritiCredentials(token, username);
                intTokenInput.value = "";
                const check = warn("Could not reach the server to check this token. Saved for this tab anyway.");
                writeCheck(INT_STATE, check);
                paint(intStatus, check);
                return;
            }
            let data = {};
            try {
                data = await response.json();
            } catch (error) {
                data = {};
            }
            if (response.status === 401) {
                paint(intStatus, bad("The Arsenal API key was refused, so the Intigriti check could not run."));
                return;
            }
            if (response.status !== 200) {
                const reason = (data.error && data.error.message) || "";
                setIntigritiCredentials(token, username);
                intTokenInput.value = "";
                const check = warn(
                    (reason || "Could not check with Intigriti right now (HTTP " + response.status + ").") +
                        " Saved for this tab anyway."
                );
                writeCheck(INT_STATE, check);
                paint(intStatus, check);
                return;
            }
            const result = data.result || {};
            if (result.ok) {
                setIntigritiCredentials(token, username);
                intTokenInput.value = "";
                const scheme = INT_SCHEMES[result.scheme] || (result.scheme ? String(result.scheme) : "a scheme it did not name");
                const count = typeof result.program_count === "number" ? result.program_count : null;
                const check = ok(
                    "Intigriti accepted the token as " +
                        scheme +
                        "." +
                        (count === null
                            ? ""
                            : " " + count + (count === 1 ? " program" : " programs") + " visible.")
                );
                writeCheck(INT_STATE, check);
                paint(intStatus, check);
                loadIntigritiPrograms();
                return;
            }
            /* A refused token is not stored. The username stays in the field:
             * it is not the secret, and retyping the half that is usually right
             * is what makes a wrong token look like a wrong everything. */
            clearIntigritiCredentials();
            writeCheck(INT_STATE, null);
            intTokenInput.value = "";
            intTokenInput.focus();
            paint(
                intStatus,
                bad((result.message || "Intigriti refused this token.") + " Nothing was saved.")
            );
        });

        document.getElementById("int-clear").addEventListener("click", function () {
            clearIntigritiCredentials();
            writeCheck(INT_STATE, null);
            intTokenInput.value = "";
            intUserInput.value = "";
            intOptions.innerHTML = "";
            intDetail.innerHTML = "";
            showIntigritiState();
            loadIntigritiPrograms();
        });

        const loadIntigritiPrograms = async function () {
            const creds = intigritiCredentials();
            if (!creds.token) {
                intSearch.disabled = true;
                intOptions.innerHTML = "";
                intDetail.innerHTML = "";
                paint(intProgramsStatus, {
                    state: "idle",
                    message: "save an Intigriti token above to list your programs"
                });
                return;
            }
            intSearch.disabled = true;
            paint(intProgramsStatus, { state: "checking", message: "reading your programs from Intigriti..." });
            let response;
            try {
                response = await fetch("/api/intigriti/programs", { headers: intHeaders() });
            } catch (error) {
                paint(intProgramsStatus, warn("Could not reach the server to list programs."));
                return;
            }
            let data = {};
            try {
                data = await response.json();
            } catch (error) {
                data = {};
            }
            if (!response.ok) {
                const reason = (data.error && data.error.detail && data.error.detail.reason) || "";
                const message = (data.error && data.error.message) || "HTTP " + response.status;
                paint(
                    intProgramsStatus,
                    bad("Intigriti could not list programs: " + message + (reason ? " [" + reason + "]" : ""))
                );
                return;
            }
            const result = data.result || {};
            const programs = result.programs || [];
            if (!programs.length) {
                paint(intProgramsStatus, warn("Intigriti returned no programs for this token."));
                return;
            }
            /* The option carries the handle, because a guid in the search box
             * tells him nothing, and the index maps it back to the id the route
             * takes. A program with no handle falls back to its id. */
            intigritiIndex = {};
            intOptions.innerHTML = programs
                .map(function (program) {
                    const value = String(program.handle || program.id || "");
                    if (!value) {
                        return "";
                    }
                    intigritiIndex[value] = String(program.id || value);
                    const label =
                        (program.name || program.handle || program.id) +
                        (program.handle ? " (" + program.handle + ")" : "");
                    return '<option value="' + esc(value) + '">' + esc(label) + "</option>";
                })
                .join("");
            intSearch.disabled = false;
            paint(
                intProgramsStatus,
                ok(programs.length + (programs.length === 1 ? " program" : " programs") + " available")
            );
        };

        /* The rate and the header, as the two lines a reader came for. Every
         * number here is the server's: the panel never works out a rate or a
         * header for itself. */
        const renderIntigritiProgram = function (result) {
            const program = result.program || {};
            const enforcement = result.enforcement || {};
            const rate = enforcement.rate || {};
            const headerBlock = enforcement.headers || {};
            const set = headerBlock.set || {};
            const problems = headerBlock.problems || [];
            const gate = enforcement.gate || {};
            const scope = result.scope || {};
            const counts = scope.counts || {};
            const name = program.name || program.handle || program.id || "this program";
            const parts = [];
            parts.push(
                '<p class="h1-hint"><strong>' +
                    esc(name) +
                    "</strong>" +
                    (program.handle ? " (" + esc(program.handle) + ")" : "") +
                    (program.status ? " - " + esc(program.status) : "") +
                    "</p>"
            );
            if (rate.source === "profile") {
                const perSecond = Number(rate.per_second);
                parts.push(
                    '<p class="h1-hint">Rate: <strong>' +
                        esc(String(rate.per_second)) +
                        (perSecond === 1 ? " request per second</strong> (" : " requests per second</strong> (") +
                        esc(String(rate.per_host_per_minute)) +
                        " per host per minute), the number the program publishes." +
                        (rate.quote ? ' <span class="h1-quote">"' + esc(rate.quote) + '"</span>' : "") +
                        "</p>"
                );
            } else {
                parts.push(
                    '<p class="h1-hint">Rate: this program publishes no rate as a number, so a ' +
                        "scan uses this app's default of " +
                        esc(String(rate.default_per_host_per_minute || 0)) +
                        " per host per minute.</p>"
                );
            }
            const names = Object.keys(set);
            if (problems.length) {
                parts.push(
                    '<p class="h1-hint">Required header: a run is refused, because ' +
                        esc(problems.join("; ")) +
                        ".</p>"
                );
            } else if (names.length) {
                parts.push(
                    '<p class="h1-hint">Required header: every request carries <strong>' +
                        esc(
                            names
                                .map(function (header) {
                                    return header + ": " + set[header];
                                })
                                .join(", ")
                        ) +
                        "</strong>.</p>"
                );
            } else {
                parts.push('<p class="h1-hint">Required header: this program requires none.</p>');
            }
            if (gate.status && gate.status !== "allowed") {
                parts.push(
                    '<p class="h1-hint">Program rules: ' +
                        esc(String(gate.status)) +
                        (gate.message ? " - " + esc(gate.message) : "") +
                        (gate.quote ? ' <span class="h1-quote">"' + esc(gate.quote) + '"</span>' : "") +
                        "</p>"
                );
            } else if (gate.status === "allowed") {
                parts.push('<p class="h1-hint">Program rules: automated testing is allowed.</p>');
            }
            if (gate.safe_harbour === false) {
                parts.push(
                    '<p class="h1-hint">Safe harbour: the program records none for testing it ' +
                        "authorises.</p>"
                );
            } else if (gate.safe_harbour === true) {
                parts.push('<p class="h1-hint">Safe harbour: offered.</p>');
            }
            if (typeof counts.total === "number") {
                const unmatchable = Object.keys(counts.unmatchable || {}).reduce(function (sum, key) {
                    return sum + (counts.unmatchable[key] || 0);
                }, 0);
                parts.push(
                    '<p class="h1-hint">Scope: ' +
                        esc(String(counts.matchable || 0)) +
                        " entries a host scan can match, " +
                        esc(String(unmatchable)) +
                        " it cannot, " +
                        esc(String(counts.excluded || 0)) +
                        " excluded, " +
                        esc(String(counts.total)) +
                        " in all.</p>"
                );
            }
            const manifest = result.manifest || null;
            if (manifest) {
                const assets = manifest.assets || {};
                const rows = assets.rows || [];
                const rules = manifest.rules || {};
                parts.push(
                    '<p class="h1-hint"><strong>Scope, as the program publishes it.</strong> ' +
                        esc(String(assets.count || 0)) +
                        " asset(s): " +
                        esc(String(assets.in_scope || 0)) +
                        " in scope, " +
                        esc(String(assets.out_of_scope || 0)) +
                        " carrying the Out Of Scope tier, which is excluded." +
                        (manifest.versions && manifest.versions.domains && manifest.versions.domains.id
                            ? " Domains version " + esc(String(manifest.versions.domains.id)) + "."
                            : "") +
                        "</p>"
                );
                /* A tier label is a display index, not a rank: the live API returns
                 * tierId 4 for "Tier 1" on one program and 4, 3, 6 and 7 for four
                 * different tiers on another. So the row carries the id, and the
                 * tier's severity bands when the program publishes them - or says
                 * in words that it publishes none, rather than leaving a label
                 * that implies a judgement it cannot back. */
                const tierLine = function (row) {
                    const label = String(row.tier || "no tier");
                    const id = row.tier_id === null || row.tier_id === undefined ? "" : " (id " + String(row.tier_id) + ")";
                    const excluded = row.in_scope ? "" : " (excluded)";
                    /* A band reads as the table publishes it: 9.0-10.0, not 9-10,
                     * because a severity range is a score and dropping the decimal
                     * makes 9 look like a different boundary than it is. */
                    const score = function (value) {
                        if (value === null || value === undefined) { return ""; }
                        return typeof value === "number" && Number.isInteger(value)
                            ? value.toFixed(1) : String(value);
                    };
                    const bands = (row.tier_bands || []).map(function (band) {
                        const low = score(band.min);
                        const high = score(band.max);
                        const range = (!low && !high) ? "" : " " + low + "-" + high;
                        return String(band.name || "") + range;
                    }).filter(function (text) { return text; });
                    const band = bands.length ? bands.join(", ") : String(row.tier_note || "");
                    return label + id + excluded + (band ? " - " + band : "");
                };
                /* The tiers once, with their ids, and what the program publishes
                 * about each: a label is a display index, so the id is the only
                 * portable thing on the card, and the bands are what make the
                 * label mean something. Where there are none, the card says why. */
                const tiers = ((manifest.assets || {}).tiers) || [];
                if (tiers.length) {
                    const named = tiers.map(function (tier) {
                        return String(tier.label || "") +
                            (tier.ids && tier.ids.length ? " (id " + tier.ids.join(", ") + ")" : "");
                    }).join(", ");
                    const withBands = tiers.filter(function (tier) { return tier.bands && tier.bands.length; });
                    const withoutBands = tiers.filter(function (tier) { return !(tier.bands && tier.bands.length); });
                    /* The sentence has to match the tiers it is about: saying "no bands
                     * are published" on a card where two tiers carry theirs would be
                     * the same defect as the bare label. */
                    const about = withoutBands.length === 0
                        ? "each tier carries the severity bands the program publishes."
                        : (withBands.length
                            ? withoutBands.map(function (tier) { return String(tier.label || ""); }).join(", ") +
                              ": " + String(withoutBands[0].note || "")
                            : String(withoutBands[0].note || ""));
                    parts.push(
                        '<p class="h1-hint"><strong>Tiers on this program:</strong> ' + esc(named) +
                            ". " + esc(about) + "</p>"
                    );
                }
                if (rows.length) {
                    parts.push('<table class="h1-scope"><thead><tr><th>Asset</th><th>Type</th><th>Tier</th></tr></thead><tbody>');
                    rows.forEach(function (row) {
                        parts.push(
                            "<tr><td>" + esc(String(row.endpoint || "")) + "</td><td>" +
                                esc(String(row.type || "")) +
                                (row.matchable ? "" : " - no host to scan") +
                                "</td><td>" + esc(tierLine(row)) + "</td></tr>"
                        );
                    });
                    parts.push("</tbody></table>");
                }
                parts.push(
                    '<p class="h1-hint">Automation limit: ' +
                        (rules.automated_tooling_per_second === null || rules.automated_tooling_per_second === undefined
                            ? "the program publishes none, so a run's rate is the caller's and is recorded as the caller's"
                            : "<strong>" + esc(String(rules.automated_tooling_per_second)) +
                              " requests per second</strong>") +
                        ". Safe harbour: " +
                        (rules.safe_harbour === false ? "the program records none" :
                            rules.safe_harbour === true ? "stated" : "not stated") +
                        ".</p>"
                );
                const gaps = manifest.gaps || [];
                if (gaps.length) {
                    parts.push('<p class="h1-hint">What a run has to respect:</p><ul class="h1-hint">');
                    gaps.forEach(function (gap) {
                        parts.push("<li>" + esc(String(gap.detail || gap.id || "")) + "</li>");
                    });
                    parts.push("</ul>");
                }
                const limits = manifest.limits || [];
                if (limits.length) {
                    parts.push(
                        '<p class="h1-hint"><strong>What the API could not tell you.</strong> ' +
                            "The card stops where Intigriti's API does:</p><ul class=\"h1-hint\">"
                    );
                    limits.forEach(function (limit) {
                        parts.push("<li>" + esc(String(limit.detail || limit.id || "")) + "</li>");
                    });
                    parts.push("</ul>");
                }
            } else {
                parts.push(
                    '<p class="h1-hint">No manifest came back with this program, so its scope is ' +
                        "not shown here. That is a gap in the answer, not a program with no scope.</p>"
                );
            }
            parts.push(
                '<div class="h1-hint" id="int-attest"><strong>Intigriti code of conduct.</strong> ' +
                    "It permits AI and requires the finding to be one you directly discovered, " +
                    "tested and understood, with the use of AI disclosed. These answers travel " +
                    "with every run against this program and are kept in this tab." +
                    '<label><input type="checkbox" id="int-attest-discovered"> ' +
                    "I directly discovered this finding, rather than taking a tool's output I have not checked.</label>" +
                    '<label><input type="checkbox" id="int-attest-tested"> ' +
                    "I tested it on the target myself, in a way the program allows.</label>" +
                    '<label><input type="checkbox" id="int-attest-understood"> ' +
                    "I understand why it works well enough to explain the impact and the fix without the tool's output.</label>" +
                    '<label><input type="checkbox" id="int-attest-ai"> ' +
                    "An AI tool was used anywhere in finding, testing, understanding or writing this up.</label>" +
                    '<textarea id="int-attest-disclosure" rows="3" placeholder="When and how was AI used? ' +
                    'Name the steps it did and the steps you did. Leave empty only when no AI was used."></textarea>' +
                    '<button type="button" id="int-attest-save">Record these answers for this tab</button> ' +
                    '<span id="int-attest-state"></span></div>'
            );
            parts.push(
                '<div class="h1-hint" id="int-draft"><strong>Submission draft.</strong> ' +
                    "Paste the finding as JSON (title, details, impact, asset, endpoint, cvss_score, " +
                    "cvss_vector, evidence), and the draft comes back in Intigriti's own fields. " +
                    "Nothing is submitted: the researcher API has no submission endpoint." +
                    '<textarea id="int-draft-finding" rows="5" placeholder=\'{"title": "...", "asset": "...", ' +
                    '"endpoint": "...", "cvss_score": 8.1, "cvss_vector": "CVSS:3.1/...", "details": "...", ' +
                    '"impact": "...", "evidence": [{"kind": "response", "label": "...", "excerpt": "..."}]}\'></textarea>' +
                    '<button type="button" id="int-draft-compose">Compose the draft</button> ' +
                    '<span id="int-draft-state"></span><div id="int-draft-out"></div></div>'
            );
            parts.push(
                '<p class="h1-hint">Findings come from the tool you run, not from Intigriti. ' +
                    "The rate and the header above are what a scan against this program obeys.</p>"
            );
            intDetail.innerHTML = parts.join("");
            const stored = intigritiAttestation() || {};
            const boxes = {
                discovered: document.getElementById("int-attest-discovered"),
                tested: document.getElementById("int-attest-tested"),
                understood: document.getElementById("int-attest-understood"),
                ai: document.getElementById("int-attest-ai")
            };
            const disclosure = document.getElementById("int-attest-disclosure");
            const state = document.getElementById("int-attest-state");
            if (boxes.discovered) {
                boxes.discovered.checked = stored.directly_discovered === true;
                boxes.tested.checked = stored.tested_on_target === true;
                boxes.understood.checked = stored.understood === true;
                boxes.ai.checked = stored.ai_used === true;
            }
            if (disclosure && typeof stored.ai_disclosure === "string") {
                disclosure.value = stored.ai_disclosure;
            }
            if (state) {
                state.textContent = intigritiAttestation()
                    ? "recorded in this tab"
                    : "not recorded: an Intigriti run will be refused until these are answered";
            }
            const recordAttestation = async function (answers, state) {
                const picked = intigritiSelection();
                const calls = [{ layer: "platform" }];
                if (picked && picked.id) {
                    calls.push({ layer: "program", program_id: picked.id, program: picked.handle });
                }
                const done = [];
                for (let index = 0; index < calls.length; index += 1) {
                    const call = calls[index];
                    try {
                        const response = await fetch("/api/intigriti/attestation", {
                            method: "POST",
                            headers: Object.assign({
                                "Content-Type": "application/json",
                                "X-Arsenal-Key": sessionStorage.getItem("arsenalApiKey") || ""
                            }, intHeaders()),
                            body: JSON.stringify(Object.assign({
                                answers: answers,
                                recorded_from: "operator_panel"
                            }, call))
                        });
                        const data = await response.json();
                        if (!response.ok) {
                            done.push(call.layer + ": " + ((data.error && data.error.message) || response.status));
                            continue;
                        }
                        const result = data.result || {};
                        done.push(call.layer + " " + String(result.version || "").slice(0, 12) +
                                  " at " + result.made_at);
                    } catch (error) {
                        done.push(call.layer + ": " + error.message);
                    }
                }
                if (state) {
                    state.textContent = "recorded: " + done.join("; ");
                }
            };
            const save = document.getElementById("int-attest-save");
            if (save) {
                save.addEventListener("click", function () {
                    const answers = {
                        directly_discovered: Boolean(boxes.discovered && boxes.discovered.checked),
                        tested_on_target: Boolean(boxes.tested && boxes.tested.checked),
                        understood: Boolean(boxes.understood && boxes.understood.checked),
                        ai_used: Boolean(boxes.ai && boxes.ai.checked),
                        ai_disclosure: (disclosure && disclosure.value ? disclosure.value : "").trim(),
                        /* When the answer was given, and where it came from. Tab
                         * state is not a record: without these two fields a
                         * submission could not say whose word it was made on or
                         * when, which is what the answers are. */
                        recorded_at: new Date().toISOString(),
                        recorded_from: "operator_panel"
                    };
                    setIntigritiAttestation(answers);
                    /* The tab is not the record. The answers are written to the
                     * server once, keyed to this operator and the version of the
                     * code of conduct and of the program they cover, so a run can
                     * stand on them after this tab is gone - and stops standing on
                     * them when either version moves. */
                    recordAttestation(answers, state);
                    if (state) {
                        const missing = [];
                        if (!answers.directly_discovered) { missing.push("direct discovery"); }
                        if (!answers.tested_on_target) { missing.push("testing it yourself"); }
                        if (!answers.understood) { missing.push("understanding it"); }
                        if (answers.ai_used && answers.ai_disclosure.length < 20) {
                            missing.push("saying when and how AI was used");
                        }
                        state.textContent = missing.length
                            ? "recorded, but a run will be refused: still missing " + missing.join(", ")
                            : "recorded in this tab";
                    }
                });
            }
            /* The draft, composed by the server: the program's assets and the
             * code of conduct are facts the page must not be able to soften, so
             * the refusal comes back with its field and its reason and is shown
             * as it came. Nothing is submitted. */
            const plainDraft = function (result) {
                const draft = result.draft || {};
                const lines = [];
                (draft.fields || []).forEach(function (field) {
                    if (field.value === null || field.value === undefined || field.value === "") {
                        return;
                    }
                    let value = field.value;
                    if (field.id === "cvss" && typeof value === "object") {
                        value = "score " + String(value.score) + ", " + String(value.vector);
                    } else if (Array.isArray(value)) {
                        value = value.join("; ");
                    }
                    lines.push(field.label + ": " + String(value));
                });
                return lines.join("\n\n");
            };
            /* Four is what fits before the reader stops reading: the common
             * refusal is one to four problems, and those are shown whole. Past
             * that the rest are folded and counted. */
            const PROBLEMS_SHOWN = 4;
            const renderDraft = function (payload) {
                const out = document.getElementById("int-draft-out");
                const state = document.getElementById("int-draft-state");
                if (!out || !state) {
                    return;
                }
                out.textContent = "";
                const problems = payload.problems || [];
                const blocking = problems.filter(function (item) { return item.blocking; });
                state.textContent = payload.state === "ready"
                    ? "ready: " + String((payload.draft && payload.draft.fields || []).length) + " field(s)"
                    : "not submittable: " + String(blocking.length) + " problem(s)";
                const renderProblem = function (item, host) {
                    const line = document.createElement("p");
                    line.className = "h1-hint";
                    const reason = String(item.reason || "");
                    const quote = String(item.quote || "");
                    line.textContent = (item.blocking ? "Refused - " : "Note - ") +
                        String(item.field || "") + ": " + reason +
                        // The quote is appended only when the reason does not
                        // already carry it: a refusal that says the same sentence
                        // twice reads as a stutter, not as evidence.
                        (quote && reason.indexOf(quote) === -1 ? ' ("' + quote + '")' : "");
                    host.appendChild(line);
                };
                /* The server orders the problems hardest first. Three are shown,
                 * because a wall of red is read as a generic failure; the rest
                 * are one click away and counted, so nothing is hidden. */
                problems.slice(0, PROBLEMS_SHOWN).forEach(function (item) {
                    renderProblem(item, out);
                });
                const folded = problems.slice(PROBLEMS_SHOWN);
                if (folded.length) {
                    const box = document.createElement("details");
                    box.className = "h1-more-problems";
                    const summary = document.createElement("summary");
                    summary.textContent = "and " + String(folded.length) + " more problem(s)";
                    box.appendChild(summary);
                    folded.forEach(function (item) { renderProblem(item, box); });
                    out.appendChild(box);
                }
                if (payload.state !== "ready" || !payload.draft) {
                    return;
                }
                const draft = payload.draft;
                const severity = draft.severity || {};
                const head = document.createElement("p");
                head.className = "h1-hint";
                head.textContent = "Severity on Intigriti's scale: " + String(severity.name || "not assigned") +
                    (severity.min !== undefined ? " (" + String(severity.min) + "-" + String(severity.max) + ")" : "");
                out.appendChild(head);
                const table = document.createElement("table");
                // A class of its own: the draft is a label/value list, while the
                // asset table shares h1-scope and must keep its asset names in
                // the case the program wrote them.
                table.className = "h1-scope h1-draft-fields";
                (draft.fields || []).forEach(function (field) {
                    const row = document.createElement("tr");
                    const name = document.createElement("td");
                    name.textContent = String(field.label || field.id || "");
                    const value = document.createElement("td");
                    if (field.id === "cvss" && field.value && typeof field.value === "object") {
                        value.textContent = "score " + String(field.value.score) + ", " + String(field.value.vector);
                    } else if (Array.isArray(field.value)) {
                        value.textContent = field.value.join("; ");
                    } else {
                        value.textContent = field.value === null || field.value === undefined ? "(empty)" : String(field.value);
                    }
                    if (field.needs_pick) {
                        value.textContent += " (confirm this in Intigriti's form: the list is theirs)";
                    }
                    row.appendChild(name);
                    row.appendChild(value);
                    table.appendChild(row);
                });
                out.appendChild(table);
                const copy = document.createElement("button");
                copy.type = "button";
                copy.textContent = "Copy the whole draft";
                copy.addEventListener("click", function () {
                    const text = plainDraft(payload);
                    const area = document.createElement("textarea");
                    area.value = text;
                    area.style.position = "fixed";
                    area.style.opacity = "0";
                    document.body.appendChild(area);
                    area.select();
                    let done = false;
                    try { done = document.execCommand("copy"); } catch (error) { done = false; }
                    document.body.removeChild(area);
                    copy.textContent = done ? "Copied" : "Select the table and copy it";
                });
                out.appendChild(copy);
            };
            const compose = document.getElementById("int-draft-compose");
            if (compose) {
                compose.addEventListener("click", async function () {
                    const state = document.getElementById("int-draft-state");
                    const area = document.getElementById("int-draft-finding");
                    let finding;
                    try {
                        finding = JSON.parse((area && area.value) || "");
                    } catch (error) {
                        if (state) {
                            state.textContent = "That is not JSON: " + error.message;
                        }
                        return;
                    }
                    const selected = intigritiSelection();
                    if (!selected || !selected.id) {
                        if (state) {
                            state.textContent = "Pick the program from the list first: a draft is filed against its assets.";
                        }
                        return;
                    }
                    /* A draft is the step a submission starts from, so it cannot
                     * be made on an unanswered code of conduct. Answer 1 (he
                     * discovered it, not unchecked tool output) is only true
                     * because of answer 4 and his review, so the answers have to
                     * exist before the draft does. */
                    const answered = intigritiAttestation();
                    if (!answered || answered.directly_discovered !== true ||
                            answered.tested_on_target !== true || answered.understood !== true) {
                        if (state) {
                            state.textContent = "Answer the code of conduct above first: a draft cannot be " +
                                "made on an unanswered one, and the answers travel with it.";
                        }
                        return;
                    }
                    if (state) {
                        state.textContent = "composing...";
                    }
                    let response;
                    try {
                        response = await fetch("/api/intigriti/submission", {
                            method: "POST",
                            headers: Object.assign({ "Content-Type": "application/json" }, intHeaders()),
                            body: JSON.stringify({
                                program_id: selected.id,
                                finding: finding,
                                ai_use: intigritiAttestation()
                            })
                        });
                    } catch (error) {
                        if (state) {
                            state.textContent = "Could not reach the server to compose the draft.";
                        }
                        return;
                    }
                    let data = {};
                    try {
                        data = await response.json();
                    } catch (error) {
                        data = {};
                    }
                    if (!response.ok) {
                        const message = (data.error && data.error.message) || "HTTP " + response.status;
                        const reason = (data.error && data.error.detail && data.error.detail.reason) || "";
                        if (state) {
                            state.textContent = message + (reason ? " [" + reason + "]" : "");
                        }
                        return;
                    }
                    renderDraft(data.result || {});
                });
            }
            return {
                name: name,
                rate: rate.source === "profile" ? rate.per_second + " per second" : "this app's default",
                header: names.length ? names.join(", ") : "none"
            };
        };

        intSearch.addEventListener("change", async function () {
            const picked = (intSearch.value || "").trim();
            if (!picked) {
                return;
            }
            const id = intigritiIndex[picked];
            if (!id) {
                paint(intProgramsStatus, warn("Pick one of your programs from the list."));
                return;
            }
            intDetail.innerHTML = "";
            paint(intProgramsStatus, { state: "checking", message: "reading that program..." });
            let response;
            try {
                response = await fetch("/api/intigriti/programs/" + encodeURIComponent(id), {
                    headers: intHeaders()
                });
            } catch (error) {
                paint(intProgramsStatus, warn("Could not reach the server for that program."));
                return;
            }
            let data = {};
            try {
                data = await response.json();
            } catch (error) {
                data = {};
            }
            if (!response.ok) {
                const detail = (data.error && data.error.detail) || {};
                const message = (data.error && data.error.message) || "HTTP " + response.status;
                if (detail.restricted) {
                    /* A refusal that does not say what would unlock it is a dead end.
                     * Each cause carries its source, so a fact the API does not
                     * return is named as reported rather than presented as ours. */
                    paint(intProgramsStatus, warn("Restricted access to that program, not a missing program."));
                    const causes = detail.causes || [];
                    const lines = causes.map(function (item) {
                        const fromApi = String(item.source || "") === "platform";
                        return "<li>" + esc(String(item.cause || "")) +
                            ' <span class="h1-source">(' + (fromApi ? "the platform's own reason"
                                : "source: " + esc(String(item.source || ""))) + ")</span>" +
                            '<br><span class="h1-unlock">what would unlock it: ' +
                            esc(String(item.unlock || "")) + "</span></li>";
                    }).join("");
                    /* The lead says only what the status means; the four causes and
                     * their sources are the list below it, not repeated above it. */
                    intDetail.innerHTML =
                        '<div class="h1-scope-block"><strong>Why this program is restricted</strong>' +
                        '<p class="h1-hint">Intigriti accepted the token and refused this request. ' +
                        "That is restricted access, not a missing program: the platform answers a 403 " +
                        "for each of the reasons below, and a wrong URL gets the same status.</p>" +
                        (lines ? '<ul class="h1-causes">' + lines + "</ul>" : "") +
                        "</div>";
                    return;
                }
                paint(
                    intProgramsStatus,
                    bad("Intigriti could not open that program: " + message +
                        (detail.reason ? " [" + detail.reason + "]" : ""))
                );
                return;
            }
            setIntigritiSelection({ source: "intigriti", id: id, handle: picked });
            const shown = renderIntigritiProgram(data.result || {});
            /* The selection is the same selection the scan reads: the handle in
             * the program field, the guid beside it, and the platform it came
             * from. Picking a program here used to change nothing a scan saw. */
            const record = data.result || {};
            const programRecord = record.program || {};
            const scopeRecord = record.scope || {};
            rememberProgram(
                {
                    handle: programRecord.handle || picked,
                    program_id: programRecord.id || id,
                    name: programRecord.name || "",
                    source: "intigriti",
                    assets: (scopeRecord.entries || [])
                        .filter(function (entry) { return entry && entry.matchable; })
                        .map(function (entry) {
                            return {
                                asset_identifier: entry.endpoint,
                                asset_type: String(entry.type || "").toLowerCase() === "wildcard"
                                    ? "WILDCARD"
                                    : "URL"
                            };
                        })
                },
                "intigriti"
            );
            paint(
                intProgramsStatus,
                ok(shown.name + ": " + shown.rate + "; required header " + shown.header + ".")
            );
        });

        showIntigritiState();
        loadIntigritiPrograms();
    }

    window.arsenal = {
        fetch: arsenalFetch,
        errorText: errorText,
        authorizationText: authorizationText,
        getKey: getKey,
        setKey: setKey,
        hasKey: hasKey,
        clearKey: clearKey,
        hackeroneCredentials: hackeroneCredentials,
        hackeroneHeaders: hackeroneHeaders,
        attestedAllowed: attestedAllowed,
        programEmptyMessage: programEmptyMessage,
        setHackeroneCredentials: setHackeroneCredentials,
        clearHackeroneCredentials: clearHackeroneCredentials,
        intigritiAttestation: intigritiAttestation,
        setIntigritiAttestation: setIntigritiAttestation,
        intigritiSelection: intigritiSelection,
        setIntigritiSelection: setIntigritiSelection,
        currentProgram: currentProgram,
        programHandle: programHandle,
        renderSettings: renderSettings
    };
})();

/* ---------------------------------------------------------------- results
 * One way to read a result, on every surface: the summary first, then the
 * findings, then the raw output collapsed. Every string in a finding or a tool
 * output came from a target or a tool, so it is set as text, never as markup.
 */
(function () {
    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) { node.className = className; }
        if (text !== undefined && text !== null) { node.textContent = String(text); }
        return node;
    }

    const SEVERITY_ORDER = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

    function severityLabel(value) {
        const name = String(value || "info").toLowerCase();
        return name.charAt(0).toUpperCase() + name.slice(1);
    }

    function fallbackCopy(text, done) {
        const area = document.createElement("textarea");
        area.value = text;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        try { document.execCommand("copy"); done(); } catch (error) { /* nothing to do */ }
        document.body.removeChild(area);
    }

    function copyToClipboard(text, button) {
        const done = function () {
            const original = button.innerText;
            button.innerText = "Copied";
            setTimeout(function () { button.innerText = original; }, 1500);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text, done); });
        } else {
            fallbackCopy(text, done);
        }
    }

    /* A finding is a candidate until its own recorded request has confirmed it,
     * so every card says which state it is in, next to the confidence. A
     * finding that was never through validation says so instead of looking
     * confirmed. */
    const STATE_LABELS = {
        validated: "Validated",
        not_validated: "Not validated",
        could_not_validate: "Could not be validated"
    };
    const STATE_CLASSES = {
        validated: "is-validated",
        not_validated: "is-not-validated",
        could_not_validate: "is-could-not-validate"
    };

    function stateBadge(finding) {
        const validation = finding.validation || {};
        const state = String(validation.state || "");
        const badge = el("span", "finding-state " + (STATE_CLASSES[state] || "is-unchecked"),
            STATE_LABELS[state] || "Not validated yet");
        const why = [];
        if (validation.reason) { why.push(String(validation.reason).replace(/_/g, " ")); }
        if (validation.detail) { why.push(String(validation.detail)); }
        if (why.length) { badge.title = why.join(" - "); }
        return badge;
    }

    function findingCard(finding) {
        const severity = String(finding.severity || "info").toLowerCase();
        const card = el("article", "finding sev-" + severity);

        const head = el("div", "finding-head");
        head.appendChild(el("span", "finding-sev", severityLabel(severity)));
        head.appendChild(el("h4", "finding-title", finding.title || "Finding"));
        card.appendChild(head);

        const meta = el("p", "finding-meta");
        const bits = [];
        if (finding.confidence) {
            /* Confidence is about the observation: how firmly this run saw the
             * thing it recorded. It says nothing about whether the finding is
             * submittable, which is the validation state below it. */
            bits.push(document.createTextNode(finding.confidence + " observation"));
        }
        if (finding.target) { bits.push(document.createTextNode(finding.target)); }
        const asset = finding.asset || {};
        if (asset.value) {
            bits.push(document.createTextNode(
                "scope: " + asset.value + (asset.type ? " (" + asset.type + ")" : "")));
        }
        const sources = (finding.sources || []).map(function (item) { return item.tool_id; })
            .filter(Boolean);
        if (sources.length) {
            bits.push(document.createTextNode(
                "found by " + Array.from(new Set(sources)).join(", ")));
        }
        bits.forEach(function (node, index) {
            if (index) { meta.appendChild(document.createTextNode(" · ")); }
            meta.appendChild(node);
        });
        card.appendChild(meta);

        /* The validation state gets its own line, always: it answers a different
         * question from the observation confidence, so it does not sit next to
         * it where "certain" and "not validated yet" read as one contradiction.
         * A finding with no validation block has not been validated, and says
         * so instead of staying silent. */
        const validation = finding.validation || {};
        const state = String(validation.state || "");
        const stateLine = el("p", state === "validated"
            ? "finding-submittable" : "finding-not-submittable");
        stateLine.appendChild(stateBadge(finding));
        stateLine.appendChild(document.createTextNode(state === "validated"
            ? " This finding was confirmed by re-issuing its own recorded request."
            : " Not submittable: this finding was not validated." +
              (validation.detail ? " " + validation.detail : "")));
        card.appendChild(stateLine);

        if (finding.checked) { card.appendChild(el("p", "finding-checked", "Checked: " + finding.checked)); }
        if (finding.why_it_matters) {
            card.appendChild(el("p", "finding-why", "Why it matters: " + finding.why_it_matters));
        }
        if (finding.remediation) {
            card.appendChild(el("p", "finding-fix", "Remediation: " + finding.remediation));
        }

        (finding.evidence || []).forEach(function (item) {
            const confirming = /^validation /i.test(String(item.label || ""));
            const block = el("div", "finding-evidence" + (confirming ? " is-validation" : ""));
            block.appendChild(el("span", "finding-evidence-label",
                (item.label || "evidence") + (item.kind ? " (" + item.kind + ")" : "")));
            block.appendChild(el("pre", "", item.excerpt || ""));
            card.appendChild(block);
        });

        const actions = el("div", "finding-actions");
        const reportText = finding.report_block ||
            ("## " + (finding.title || "Finding") + "\n\n" + JSON.stringify(finding.report || {}, null, 2));
        const copy = el("button", "copy-btn", "Copy report block");
        copy.type = "button";
        copy.addEventListener("click", function () { copyToClipboard(reportText, copy); });
        actions.appendChild(copy);
        const toggle = el("button", "copy-btn ghost", "Show report block");
        toggle.type = "button";
        const reportBlock = el("pre", "finding-report", reportText);
        reportBlock.style.display = "none";
        toggle.addEventListener("click", function () {
            const open = reportBlock.style.display === "none";
            reportBlock.style.display = open ? "block" : "none";
            toggle.innerText = open ? "Hide report block" : "Show report block";
        });
        actions.appendChild(toggle);
        card.appendChild(actions);
        card.appendChild(reportBlock);
        return card;
    }

    /* Facts about the target that are context rather than findings: the host
     * list, the CDN in front of it, the networks behind it. Same title, detail
     * and evidence, no severity, and their own section so the findings count
     * means what it says. */
    function contextBlock(items) {
        const wrap = el("div", "run-context");
        wrap.appendChild(el("p", "context-head",
            "Context: " + items.length + " fact(s) about the target that are not findings"));
        items.forEach(function (item) {
            const block = el("div", "context-item");
            block.appendChild(el("h5", "context-title", item.title || ""));
            if (item.summary) { block.appendChild(el("p", "context-detail", item.summary)); }
            (item.evidence || []).forEach(function (piece) {
                block.appendChild(el("span", "finding-evidence-label", piece.label || "evidence"));
                block.appendChild(el("pre", "context-excerpt", piece.excerpt || ""));
            });
            wrap.appendChild(block);
        });
        return wrap;
    }

    /* The pipeline plan: what would run, under which limits, and what the
     * program's own rules say about it - before anything is sent. */
    function pipelineBlock(plan) {
        const data = plan || {};
        const wrap = el("div", "pipeline");
        const state = String(data.state || "");
        wrap.appendChild(el("p", "pipeline-head " + (state === "refused" ? "is-caution" : ""),
            data.sentence || "No plan."));
        const limits = data.limits || {};
        if (state === "ready") {
            wrap.appendChild(el("p", "pipeline-limits",
                "At most " + (limits.max_checks || 0) + " checks · " + (limits.workers || 1) +
                " at a time · " + (limits.check_timeout_seconds || 0) + "s each · " +
                (limits.per_host_per_minute || 0) + " per host per minute"));
        }
        const gate = data.gate || {};
        if (gate.status) {
            wrap.appendChild(el("p", "pipeline-gate is-" + gate.status,
                "Program rules: " + gate.status +
                (gate.quote ? " - \"" + gate.quote + "\"" : "") +
                (gate.section ? " (" + gate.section + ")" : "")));
        }
        const checks = data.checks || [];
        if (checks.length) {
            const table = el("table", "plan-table");
            const head = el("tr", null);
            ["#", "tool", "endpoint", "parameter", "check", "callback"].forEach(function (label) {
                head.appendChild(el("th", null, label));
            });
            table.appendChild(head);
            checks.forEach(function (check, index) {
                const row = el("tr", "pipeline-row");
                row.appendChild(el("td", "plan-rank", index + 1));
                row.appendChild(el("td", "plan-tool", check.tool_name || check.tool_id || ""));
                row.appendChild(el("td", "plan-endpoint",
                    (check.method || "GET") + " " + (check.endpoint || "")));
                row.appendChild(el("td", "plan-parameter", check.parameter || "(no parameter)"));
                row.appendChild(el("td", "plan-check", check.check || ""));
                row.appendChild(el("td", "plan-check", check.blind ? "blind: proved by callback" : ""));
                table.appendChild(row);
            });
            wrap.appendChild(table);
        }
        const skipped = data.skipped || [];
        if (skipped.length) {
            wrap.appendChild(el("p", "plan-note",
                skipped.length + " check(s) were left out: " +
                skipped.map(function (item) { return (item.tool_id || "") + " - " + item.why_not; })
                    .join("; ")));
        }
        if (data.over_cap) {
            wrap.appendChild(el("p", "plan-note",
                data.over_cap + " more were over this run's cap and were not planned."));
        }
        return wrap;
    }

    /* Callbacks: the host the engine handed out, and what became of it. A
     * reader needs to see which checks claimed a callback and whether one came
     * back, because an unproven callback is not a weakness. */
    function callbacksBlock(callbacks) {
        const wrap = el("div", "run-callbacks");
        const counts = callbacks.counts || {};
        wrap.appendChild(el("p", "callbacks-head",
            "Callback host " + ((callbacks.hosts || []).join(", ") || "none") + " · " +
            (counts.proven || 0) + " of " + (counts.offered || 0) + " came back"));
        (callbacks.items || []).forEach(function (item) {
            wrap.appendChild(el("p", "callback-item " + (item.state === "proven" ? "is-proven" : "is-unproven"),
                (item.state === "proven" ? "proven" : "unproven") +
                (item.tool_id ? " (" + item.tool_id + ")" : "") + ": " +
                (item.sentence || "")));
        });
        return wrap;
    }

    function findingsList(findings, emptyText) {
        const wrap = el("div", "findings");
        const list = (findings || []).slice().sort(function (a, b) {
            const left = SEVERITY_ORDER[String(a.severity || "info").toLowerCase()] || 0;
            const right = SEVERITY_ORDER[String(b.severity || "info").toLowerCase()] || 0;
            return right - left;
        });
        if (!list.length) {
            wrap.appendChild(el("p", "findings-none", emptyText || "No findings."));
            return wrap;
        }
        list.forEach(function (finding) { wrap.appendChild(findingCard(finding)); });
        return wrap;
    }

    /* A collapsed section: the label says what it holds and how many lines, and
     * nothing inside competes with the summary or the findings until asked. */
    const ERROR_LINE = /traceback|error|exception|failed|failure|refused|timed out|timeout|denied|forbidden|unauthorized|unable|could not|no such|not found|max retries exceeded/i;

    function errorLines(text) {
        return String(text || "").split("\n").filter(function (line) {
            const trimmed = line.trim();
            if (!trimmed) { return false; }
            if (/^\[(\*|\+|i)\]/.test(trimmed)) { return false; }
            return ERROR_LINE.test(trimmed);
        }).length;
    }

    /* The label says what the block holds. A section called "Error output" that
     * carries only progress lines misleads as badly as a false clean result. */
    function outputLabel(base, text, errors) {
        const lines = String(text || "").split("\n").filter(function (line) {
            return line.trim();
        }).length;
        if (!lines) { return base + " (0 lines)"; }
        const count = (errors === undefined || errors === null) ? errorLines(text) : errors;
        if (!count) { return "Progress output (" + lines + " lines)"; }
        return "Error output (" + lines + " lines, " + count + (count === 1 ? " error)" : " errors)");
    }

    function collapsed(label, text) {
        const lines = String(text || "").split("\n").filter(function (line) { return line.trim(); });
        const details = el("details", "raw-output");
        /* A label that already says how many lines it holds is used as it is;
         * the server sends one for the error block, which also counts errors. */
        const text_ = /\(\d+\s+lines?/i.test(label)
            ? label
            : label + " (" + lines.length + (lines.length === 1 ? " line" : " lines") + ")";
        details.appendChild(el("summary", "raw-output-label", text_));
        if (lines.length) {
            details.appendChild(el("pre", "raw-output-body", text));
        } else {
            details.appendChild(el("p", "raw-output-empty", "nothing"));
        }
        return details;
    }

    /* What a route did when the run asked it, in a few words. A 200 and a 302
     * into a sign-in page are different facts about the same path, and a reader
     * deciding what to run needs the difference on the row. */
    function existenceLabel(entry) {
        const state = String(entry.existence || "unchecked");
        const status = (entry.route_status === null || entry.route_status === undefined)
            ? "" : " " + entry.route_status;
        const followed = (entry.route_followed === null || entry.route_followed === undefined)
            ? "" : " then " + entry.route_followed;
        if (state === "answered") { return "answered" + status + followed; }
        if (state === "redirected") {
            /* A redirect is a pointer, not an answer: the row says where it went
             * and whether the follow came back with anything. */
            return "redirected" + status +
                (entry.route_lands_on === "login" ? " to sign-in" : "") +
                (entry.route_follow_state === "redirected" ? ", still redirected after one follow" :
                    (entry.route_follow_detail ? ", not followed" : ""));
        }
        if (state === "refused") { return "refused" + status + followed; }
        if (state === "rejected") { return "rejected" + status + followed; }
        if (state === "not_found") { return "404" + followed; }
        if (state === "could_not_ask") { return "no answer"; }
        return "not asked";
    }

    /* The test plan: one row per endpoint and parameter, in the order the run
     * thinks it should be worked. The notes under it are the run's own caveats,
     * so they sit with the plan rather than in a log nobody opens. */
    function planBlock(plan, checks) {
        const data = plan || {};
        const asked = checks || {};
        const wrap = el("div", "plan");
        if (asked.state === "checked") {
            const bits = ["Asked " + (asked.attempted || 0) +
                ((asked.attempted === 1) ? " path" : " paths") + ", once each"];
            if (asked.followed) { bits.push(asked.followed + " redirect(s) followed once"); }
            if (asked.answered) { bits.push(asked.answered + " answered"); }
            if (asked.redirected) { bits.push(asked.redirected + " redirected again, not confirmed"); }
            if (asked.refused) { bits.push(asked.refused + " refused"); }
            if (asked.not_found) { bits.push(asked.not_found + " came back 404"); }
            if (asked.over_cap) { bits.push(asked.over_cap + " left over the cap"); }
            wrap.appendChild(el("p", "plan-head", bits.join(" · ")));
        } else if (asked.reason === "program_forbidden" || asked.reason === "rules_unread") {
            wrap.appendChild(el("p", "plan-head is-caution",
                asked.sentence || "No path was asked for."));
        }
        const entries = data.entries || [];
        if (entries.length) {
            const table = el("table", "plan-table");
            const head = el("tr", null);
            ["#", "endpoint", "parameter", "route", "tool", "check"].forEach(function (label) {
                head.appendChild(el("th", null, label));
            });
            table.appendChild(head);
            entries.forEach(function (entry) {
                const row = el("tr", "plan-row-" + String(entry.existence || "unchecked"));
                row.appendChild(el("td", "plan-rank", entry.rank));
                row.appendChild(el("td", "plan-endpoint",
                    (entry.method || "GET") + " " + (entry.endpoint || "")));
                row.appendChild(el("td", "plan-parameter",
                    (entry.parameter || "(no parameter)") + " (" +
                    (entry.parameter_in || "none") + ", " +
                    (entry.parameter_confidence || "inferred") + ")"));
                row.appendChild(el("td", "plan-route", existenceLabel(entry)));
                row.appendChild(el("td", "plan-tool", entry.tool_id || ""));
                row.appendChild(el("td", "plan-check", entry.check || ""));
                table.appendChild(row);
            });
            wrap.appendChild(table);
        } else {
            wrap.appendChild(el("p", "plan-empty",
                "No endpoint was found that a tool in the catalogue can test."));
        }
        (data.notes || []).forEach(function (note) {
            wrap.appendChild(el("p", "plan-note", note));
        });
        return wrap;
    }

    /* Re-issuing each finding's own recorded request is the only thing that
     * turns a candidate into a finding, so it is a step the reader starts
     * here and the server does under the program's rules. */
    function validationBar(findings, target, program, mount, runId) {
        const wrap = el("div", "validation-bar");
        const button = el("button", "copy-btn", "Validate findings");
        button.type = "button";
        const note = el("p", "validation-note", "");
        button.addEventListener("click", function () {
            const original = button.innerText;
            button.disabled = true;
            button.innerText = "Validating...";
            note.className = "validation-note";
            note.innerText = "";
            const fetchJson = (window.arsenal && window.arsenal.fetch) || null;
            if (!fetchJson) {
                button.disabled = false;
                button.innerText = original;
                note.className = "validation-note is-failed";
                note.innerText = "Could not validate: the page could not reach the API.";
                return;
            }
            /* A run that was kept takes the states back, so what the reader
             * sees now is what the run says later. Only a caller holding
             * findings with no run falls back to the list route. */
            const toRun = Boolean(runId);
            const url = toRun ? "/api/validate/run/" + encodeURIComponent(runId)
                : "/api/validate/findings";
            const body = toRun
                ? {target: target, program: program}
                : {target: target, program: program, findings: findings};
            fetchJson(url, {
                method: "POST",
                body: JSON.stringify(body)
            }).then(function (res) {
                button.disabled = false;
                button.innerText = original;
                if (!res.ok) {
                    note.className = "validation-note is-failed";
                    note.innerText = "Could not validate: " +
                        ((window.arsenal.errorText && window.arsenal.errorText(res.data)) ||
                         ("HTTP " + res.status));
                    return;
                }
                const result = res.data.result || {};
                const summary = result.validation || {};
                mount.innerText = "";
                mount.appendChild(findingsList(result.findings || [], null));
                note.className = "validation-note is-done";
                note.innerText = summary.summary || "";
            }).catch(function (error) {
                button.disabled = false;
                button.innerText = original;
                note.className = "validation-note is-failed";
                note.innerText = "Could not validate: " + error.message;
            });
        });
        wrap.appendChild(button);
        wrap.appendChild(note);
        return wrap;
    }

    function renderRun(container, run) {
        if (!container) { return; }
        const data = run || {};
        container.innerText = "";
        container.style.display = "block";

        /* 1. the summary: status and what happened, in one line */
        const summaryText = data.summary || (data.diagnosis && data.diagnosis.message) || "";
        const head = el("p", "result-summary" + (data.failed ? " is-failed" : ""), summaryText);
        container.appendChild(head);

        /* 1a. what the run was worth. Three words, and the sentence that says
         * why: a result that examined nothing is not a result in any scope, and
         * the reader should not have to infer that from an empty list. A verdict
         * about a scope prints its scope on the same line, so the word cannot be
         * read as a property of the target. */
        const verdictBlock = data.verdict || null;
        if (verdictBlock && verdictBlock.verdict) {
            const billable = Boolean(verdictBlock.billable);
            const limits = verdictBlock.limits || null;
            const scope = (limits && limits.surface)
                ? " · checked " + limits.surface +
                  (limits.check_class ? " · " + limits.check_class : "") +
                  (limits.at ? " · " + limits.at : "")
                : "";
            container.appendChild(el("p",
                "result-verdict" + (billable ? " is-billable" : " is-not-billable"),
                "Verdict: " + verdictBlock.verdict + scope +
                (billable ? " · billable" : " · not billable")));
            if (verdictBlock.sentence) {
                container.appendChild(el("p", "result-verdict-why", verdictBlock.sentence));
            }
        }
        /* the order: every run this scan made, counted once, and never one
         * number for runs that examined something and runs that did not */
        const order = data.verdicts || null;
        if (order && order.counts) {
            container.appendChild(el("p", "result-verdict order", order.sentence || ""));
        }
        const rows = data.verdict_rows || [];
        if (rows.length) {
            const table = el("table", "verdict-table");
            const tableHead = el("tr", null);
            ["tool", "verdict"].forEach(function (label) {
                tableHead.appendChild(el("th", null, label));
            });
            table.appendChild(tableHead);
            rows.forEach(function (row) {
                const line = el("tr", row.billable ? "is-billable" : "is-not-billable");
                line.appendChild(el("td", null, row.tool || ""));
                line.appendChild(el("td", null, row.verdict || ""));
                table.appendChild(line);
            });
            container.appendChild(table);
        }

        /* the scan id belongs under the message, not in it */
        const trace = data.trace || {};
        const traceBits = [];
        if (trace.scan_id) {
            const id = String(trace.scan_id);
            traceBits.push(id.indexOf("scan_") === 0 ? id : "scan " + id);
        }
        if (trace.scope) { traceBits.push(trace.scope); }
        if (trace.duration_ms !== undefined && trace.duration_ms !== null) {
            traceBits.push(trace.duration_ms + " ms");
        }
        if (traceBits.length) {
            container.appendChild(el("p", "result-trace", traceBits.join(" · ")));
        }
        const diagnosis = data.diagnosis || {};
        if (diagnosis.detail && diagnosis.detail !== summaryText) {
            container.appendChild(el("p", "result-cause", diagnosis.detail));
        }
        if (diagnosis.hint) {
            container.appendChild(el("p", "result-hint", diagnosis.hint));
        }

        /* the failures the tool reported about itself: not findings, and not
         * silent either */
        (data.diagnostics || []).forEach(function (item) {
            container.appendChild(el("p", "result-diagnostic",
                "Diagnostic: " + (item.message || "")));
        });

        /* 2. the findings. The sentence under an empty list is the server's
         * decision (failures.no_findings_line), so a run that could not
         * complete never carries the clean one. No sentence, no line. */
        if (data.findings && data.findings.length) {
            const block = el("div", "run-findings");
            const mount = el("div", "findings-mount");
            mount.appendChild(findingsList(data.findings, null));
            if (data.target) {
                block.appendChild(validationBar(data.findings, data.target,
                    data.program || "", mount, data.run_id || ""));
            }
            block.appendChild(mount);
            container.appendChild(block);
        } else if (data.no_findings_line) {
            container.appendChild(findingsList([], data.no_findings_line));
        }

        /* 1a. the pipeline plan, before anything it describes has run */
        if (data.pipeline && (data.pipeline.checks || data.pipeline.state)) {
            container.appendChild(pipelineBlock(data.pipeline));
        }

        /* 1b. the run's callbacks, when the engine handed a host out */
        const callbacks = data.callbacks || (data.pipeline && data.pipeline.callbacks) || null;
        if (callbacks && callbacks.state === "used") {
            container.appendChild(callbacksBlock(callbacks));
        }

        /* 2a. the context: facts the run established that nobody submits */
        if (data.context && data.context.length) {
            container.appendChild(contextBlock(data.context));
        }

        /* 2b. the plan, when the caller sent one: what to run, and what the run
         * already learned about each route */
        if (data.plan) {
            container.appendChild(planBlock(data.plan, data.route_checks));
        }

        /* 3. the raw output, collapsed and secondary */
        const rawText = data.raw_output !== undefined ? data.raw_output : data.stdout;
        if (rawText !== undefined && rawText !== null) {
            container.appendChild(collapsed(data.raw_label || "Raw output", rawText));
        }
        if (data.error_output !== undefined && data.error_output !== null) {
            const label = data.error_label ||
                outputLabel("Error output", data.error_output, data.stderr_errors);
            container.appendChild(collapsed(label, data.error_output));
        }
    }

    /* ---------------------------------------------------------------- the step panel
     * The per-step citation, shown before the step runs: what the step is, the
     * sentence of this program's policy that governs it, and the verdict. A
     * forbidden step is refused here and names the sentence; a step the policy
     * does not settle is the person's decision, and the approval control is the
     * only thing on the panel that can turn it into a run. Nothing here starts
     * anything: the reading route sends nothing to the program.
     */
    const VERDICT_TEXT = {
        permitted: "permitted",
        forbidden: "forbidden",
        not_stated: "not stated by the policy",
        // A condition the policy states and the evidence cannot answer. Not a pass and not
        // a refusal: the send waits for the person's answer, and no answer means no send.
        unsettled: "unsettled: the policy states a condition this report cannot answer"
    };

    function stepHeadline(reading) {
        const step = reading.step || {};
        const bits = [];
        if (step.label) { bits.push(step.label); }
        if (step.kind) { bits.push(step.kind); }
        if (step.tool) { bits.push("tool " + step.tool); }
        if (step.target) { bits.push("at " + step.target); }
        return bits.join(" · ");
    }

    /* the six inputs, each with the value, where it came from, and what state it is
     * in. `live` was established for this step; `cached` came from an earlier read
     * and says when; `unknown` says why; `not_applicable` says the step does not
     * read it, rather than showing a placeholder that looks like a value. */
    function stepInputs(inputs) {
        const block = el("div", "step-inputs");
        const order = ["policy", "scope", "identification", "limits", "class", "automation"];
        order.forEach(function (name) {
            const row = inputs && inputs[name];
            if (!row) { return; }
            const line = el("div", "step-input is-" + String(row.state || "unknown"));
            line.appendChild(el("span", "step-input-name", name));
            const value = row.value === null || row.value === undefined
                ? (row.state === "not_applicable" ? "not read by this step" : "unknown")
                : (typeof row.value === "object" ? JSON.stringify(row.value) : String(row.value));
            line.appendChild(el("span", "step-input-value", value));
            line.appendChild(el("span", "step-input-state", String(row.state || "")));
            const why = row.at || row.reason || row.source || "";
            if (why) { line.appendChild(el("span", "step-input-why", String(why))); }
            block.appendChild(line);
        });
        return block;
    }

    function stepConditions(conditions) {
        const block = el("div", "step-conditions");
        (conditions || []).forEach(function (row) {
            const line = el("div", "step-condition is-" + String(row.state || "not_stated"));
            line.appendChild(el("span", "step-condition-name", row.condition || ""));
            line.appendChild(el("span", "step-condition-state", String(row.state || "")));
            if (row.quote) {
                line.appendChild(el("q", "step-condition-quote", String(row.quote)));
            }
            block.appendChild(line);
        });
        return block;
    }

    /* the approval control: the only way a `not_stated` step becomes a run, and it
     * is not offered for a step the policy forbids or permits. */
    function stepApproval(reading, payload, onChange) {
        const allowed = payload.may_run || {};
        if (!allowed.needs_decision) { return null; }
        const box = el("div", "step-approval");
        box.appendChild(el("p", "step-approval-note",
            "This program's policy does not settle this step. Silence is not permission: "
            + "the decision is yours, and it is recorded against this step and this "
            + "policy version."));
        const note = document.createElement("textarea");
        note.className = "step-approval-note-input";
        note.placeholder = "Why you are allowing it (kept with the record)";
        box.appendChild(note);
        const button = el("button", "step-approve", "Allow this step");
        button.type = "button";
        button.addEventListener("click", function () {
            button.disabled = true;
            const body = {
                program: reading.program,
                step: reading.step,
                note: note.value || ""
            };
            const fetchJson = (window.arsenal && window.arsenal.fetch) || null;
            if (!fetchJson) {
                button.disabled = false;
                bad("Could not record the approval: the page could not reach the API.");
                return;
            }
            fetchJson("/api/step/approve", {
                method: "POST",
                body: JSON.stringify(body)
            }).then(function (res) {
                button.disabled = false;
                if (!res.ok) {
                    bad("The approval was not recorded: " +
                        ((window.arsenal.errorText && window.arsenal.errorText(res.data)) ||
                         ("HTTP " + res.status)));
                    return;
                }
                if (onChange) { onChange(res.data.result || res.data); }
            }).catch(function (error) {
                button.disabled = false;
                bad("The approval was not recorded: " + String(error));
            });
        });
        box.appendChild(button);
        return box;
    }

    /* the doors: every path that starts a step, and whether it is shut. The count is
     * of the paths this app's own enumeration found, and it says so on the same line
     * as the number, because a count is not wider than the thing it counted. */
    function doorsBlock(doors) {
        const block = el("div", "step-doors");
        if (!doors) { return block; }
        const count = doors.doors;
        const shut = doors.shut;
        block.appendChild(el("p", "step-doors-count",
            shut + " of " + count + " doors shut in the paths this app enumerates"));
        const list = el("ul", "step-doors-list");
        (doors.doors_named || []).forEach(function (door) {
            const shutRow = Boolean(door.starts);
            const item = el("li", "step-door " + (shutRow ? "is-shut" : "is-open"),
                (door.route || "") + " → " + (door.starts || "no gate on this path"));
            list.appendChild(item);
        });
        (doors.in_process || []).forEach(function (door) {
            list.appendChild(el("li", "step-door " + (door.shut ? "is-shut" : "is-open"),
                (door.module || "") + " → " + (door.shut ? "below a gated door" : "no gate")));
        });
        if (doors.in_process_open && doors.in_process_open.length) {
            list.appendChild(el("li", "step-door is-open",
                "open in-process: " + doors.in_process_open.map(function (row) {
                    return row.module;
                }).join(", ")));
        }
        block.appendChild(list);
        const unverified = doors.unverified || [];
        if (unverified.length) {
            block.appendChild(el("p", "step-doors-unverified",
                "Not verified from here (" + unverified.length + "): "
                + unverified.map(function (row) { return row.script || row.module; }).join(", ")));
        }
        return block;
    }

    function renderStep(container, payload) {
        if (!container) { return; }
        const data = payload || {};
        const reading = data.reading || data;
        const allowed = data.may_run || {};
        container.innerText = "";
        container.style.display = "block";
        const verdict = String(reading.verdict || "not_stated");
        container.appendChild(el("p", "step-headline", stepHeadline(reading)));
        container.appendChild(el("p", "step-verdict is-" + verdict,
            "Verdict: " + (VERDICT_TEXT[verdict] || verdict)));
        if (reading.quote) {
            const quote = el("blockquote", "step-quote", String(reading.quote));
            container.appendChild(quote);
            container.appendChild(el("p", "step-quote-source",
                "from the program's policy"
                + (reading.section ? " · " + reading.section : "")
                + (reading.source ? " · " + reading.source : "")));
        } else {
            container.appendChild(el("p", "step-quote-none",
                reading.reason || "No sentence of this program's policy addresses this step."));
        }
        /* which of the two produced this verdict: the policy text read now, or the
         * program's stored profile. A person reading "forbidden" is entitled to know
         * that the sentence behind it was read months ago, and that the policy has
         * moved since - the reason code alone does not say it on the surface. */
        const gate = reading.gate || {};
        const automationInput = (reading.inputs || {}).automation || {};
        if (String(gate.decided_by || "") === "profile") {
            const when = automationInput.at || automationInput.source || "";
            container.appendChild(el("p", "step-source is-profile",
                "Answered by: this program's stored profile"
                + (when ? " read " + when : "")
                + ", not the policy text read now."));
            if (gate.posture_current === false) {
                container.appendChild(el("p", "step-source is-stale",
                    "The policy has moved since that profile was read, so the run needs "
                    + "your attestation before it starts."));
            }
        } else if (String(gate.decided_by || "") === "rules") {
            container.appendChild(el("p", "step-source is-text",
                "Answered by: the policy text read for this step."));
        }
        /* a list item read with its lead-in, or the fact that no lead-in could be read */
        if (reading.list_rule) {
            const rule = reading.list_rule;
            container.appendChild(el("p", "step-list-rule is-" + String(rule.kind || ""),
                (rule.kind === "submission"
                    ? "This sentence is an item under a rule about reports: "
                    : "This sentence is an item under: ")
                + "\u201c" + String(rule.quote || "") + "\u201d"));
        } else if (reading.list_unresolved) {
            container.appendChild(el("p", "step-list-rule is-unresolved",
                "The list this sentence belongs to could not be read: "
                + String(reading.list_unresolved)));
        }
        if (reading.refusal) {
            container.appendChild(el("p", "step-refusal", reading.refusal));
        }
        if (reading.note) {
            container.appendChild(el("p", "step-note", reading.note));
        }
        if (allowed.reason && !allowed.run) {
            container.appendChild(el("p", "step-blocked", allowed.reason));
        }
        container.appendChild(stepInputs(reading.inputs));
        if (reading.inputs_note) {
            container.appendChild(el("p", "step-inputs-note", reading.inputs_note));
        }
        if (reading.conditions && reading.conditions.length) {
            container.appendChild(stepConditions(reading.conditions));
        }
        const approval = stepApproval(reading, data, function (result) {
            renderStep(container, result);
        });
        if (approval) { container.appendChild(approval); }
        if (data.doors) { container.appendChild(doorsBlock(data.doors)); }
        const policy = reading.policy || {};
        const stamp = [];
        if (policy.policy_version) { stamp.push("policy version " + policy.policy_version); }
        if (policy.policy_sha256) { stamp.push(String(policy.policy_sha256).slice(0, 12)); }
        if (policy.read_at) { stamp.push("read " + policy.read_at); }
        if (reading.reader) { stamp.push(String(reading.reader)); }
        if (stamp.length) { container.appendChild(el("p", "step-stamp", stamp.join(" · "))); }
        return container;
    }

    window.arsenal = window.arsenal || {};
    window.arsenal.renderRun = renderRun;
    window.arsenal.renderStep = renderStep;
    window.arsenal.doorsBlock = doorsBlock;
    window.arsenal.renderFindings = function (container, findings, emptyText) {
        if (!container) { return; }
        container.innerText = "";
        container.style.display = "block";
        container.appendChild(findingsList(findings, emptyText));
    };
    window.arsenal.findingCard = findingCard;
})();

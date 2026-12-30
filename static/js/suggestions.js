/* The suggestion panel: what fits the typed target, and what the run gate
 * would do with each. One implementation, mounted by the tool page and by the
 * home page, so both show the same rows for the same target.
 *
 * The server answers both questions in one call (POST /api/tool_suggestions),
 * using the same checks api_run_tool uses, so a row the panel offers is a row
 * that will run, and a row it marks refused would have been refused anyway.
 * Nothing here runs on its own: the button is the only thing that starts a tool.
 */
(function () {
    const MARKUP = function (heading) {
        return "" +
            '<div class="suggest-panel" id="suggest-panel">' +
            '<h4 id="suggest-heading"></h4>' +
            '<p class="suggest-summary" id="suggest-summary"></p>' +
            '<div class="suggest-policy" id="suggest-policy" style="display: none;"></div>' +
            '<ul class="suggest-list" id="suggest-list"></ul>' +
            '<div class="suggest-actions">' +
            '<button id="suggest-run" type="button" disabled>Run ticked</button>' +
            '<span class="suggest-note" id="suggest-note"></span>' +
            "</div></div>";
    };

    function esc(text) {
        return String(text === null || text === undefined ? "" : text)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    function element(value) {
        if (!value) {
            return null;
        }
        return typeof value === "string" ? document.getElementById(value) : value;
    }

    function mount(options) {
        const settings = options || {};
        const host = element(settings.mount);
        if (!host) {
            return null;
        }
        host.innerHTML = MARKUP();
        document.getElementById("suggest-heading").innerText =
            settings.heading || "Suggested for this target";

        const targetEl = element(settings.target);
        const programEl = element(settings.program);
        const outputEl = element(settings.output);
        const listEl = document.getElementById("suggest-list");
        const summaryEl = document.getElementById("suggest-summary");
        const policyEl = document.getElementById("suggest-policy");
        const noteEl = document.getElementById("suggest-note");
        const runEl = document.getElementById("suggest-run");
        const panelEl = document.getElementById("suggest-panel");

        let items = [];
        let timer = null;
        let seq = 0;

        function programHandle() {
            /* The same helper the run uses, so the panel and the run can never
             * be checked against different programs. */
            if (window.arsenal && window.arsenal.programHandle) {
                return window.arsenal.programHandle();
            }
            return programEl ? programEl.value.trim() : "";
        }

        function target() {
            return targetEl ? targetEl.value.trim() : "";
        }

        function schedule() {
            clearTimeout(timer);
            timer = setTimeout(load, 450);
        }

        async function load() {
            if (!target()) {
                panelEl.style.display = "none";
                items = [];
                return;
            }
            if (!window.arsenal || !window.arsenal.fetch) {
                return;
            }
            const mine = ++seq;
            let res;
            try {
                res = await window.arsenal.fetch("/api/tool_suggestions", {
                    method: "POST",
                    body: JSON.stringify({ target: target(), program: programHandle() })
                });
            } catch (error) {
                res = { ok: false, status: 0, data: {} };
            }
            if (mine !== seq) {
                return; /* a later keystroke owns the panel now */
            }
            if (!res.ok) {
                items = [];
                panelEl.style.display = "block";
                summaryEl.innerText = "Could not work out what fits this target.";
                policyEl.style.display = "none";
                listEl.innerHTML = "";
                noteEl.innerText =
                    (window.arsenal && window.arsenal.errorText
                        ? window.arsenal.errorText(res.data)
                        : "") || ("Request failed (HTTP " + res.status + ")");
                noteEl.className = "suggest-note warn";
                runEl.disabled = true;
                return;
            }
            render(res.data.result || {});
        }

        function render(result) {
            items = result.candidates || [];
            panelEl.style.display = "block";

            const runnable = items.filter(function (item) { return item.runnable; }).length;
            const refused = items.length - runnable;
            const kind = result.detected_type && result.detected_type !== "unknown"
                ? result.detected_type + " target"
                : "unrecognised target";
            summaryEl.innerText =
                kind + " / " + (result.program ? "program " + result.program : "no program selected") +
                " / " + runnable + " of " + items.length + " can run" +
                perspectiveLine(result.perspective);

            const verdict = result.policy || null;
            if (verdict && verdict.status === "blocked") {
                policyEl.className = "suggest-policy";
                policyEl.style.display = "block";
                policyEl.innerHTML = "<strong>The program forbids automated tools.</strong> Its own words: " +
                    esc(verdict.sentence || verdict.message || "");
            } else if (verdict && verdict.status === "unknown") {
                policyEl.className = "suggest-policy unknown";
                policyEl.style.display = "block";
                policyEl.innerText = "The program published no rule text this app can read, so whether an " +
                    "automated tool is allowed is unknown. The run gate refuses in that state, and so does this panel.";
            } else if (verdict && verdict.status === "allowed") {
                policyEl.className = "suggest-policy ok";
                policyEl.style.display = "block";
                /* "Nothing forbids it" is not the same as "go ahead": a policy can
                 * allow the run and still close what it produces unvalidated. */
                policyEl.innerText = verdict.requirement
                    ? "Program policy: automated tools are not forbidden, but unvalidated " +
                      "automated findings are ineligible. Its own words: " + verdict.requirement
                    : "Program policy: nothing in its text forbids automated tools.";
            } else {
                policyEl.style.display = "none";
            }

            let html = "";
            items.forEach(function (item) {
                const ok = !!item.runnable;
                const boxId = "suggest-pick-" + item.id;
                html += '<li class="suggest-row ' + (ok ? "allowed" : "refused") + '">';
                html += '<input type="checkbox" id="' + boxId + '" data-id="' + esc(item.id) + '"' +
                    (ok && item.ticked ? " checked" : "") + (ok ? "" : " disabled") + ">";
                html += '<label class="suggest-body" for="' + boxId + '">';
                html += '<div class="suggest-name">' + esc(item.name || item.id) +
                    (item.origin === "program" ? '<span class="suggest-tag">from the program</span>' : "") +
                    "</div>";
                html += '<div class="suggest-reason">' + esc(item.reason || "") + "</div>";
                if (item.perspective && item.perspective.question) {
                    html += '<div class="suggest-question">' + esc(item.perspective.question.asks) + "</div>";
                }
                /* The note belongs to the rows that answer a named question and to the
                 * ones the perspective demotes. An unranked row is uncovered, not
                 * recommended against: printing "unranked" beside it would say the
                 * opposite of what is true, on a phone, once per row. */
                const pState = item.perspective && item.perspective.state;
                if (item.perspective && item.perspective.note &&
                        (pState === "answers" || pState === "demoted")) {
                    html += '<div class="suggest-perspective">' + esc(item.perspective.note) + "</div>";
                }
                if (!ok) {
                    html += '<div class="suggest-refusal"><strong>Refused, cannot be run:</strong> ' +
                        esc(item.refused_reason || "no reason recorded") + "</div>";
                }
                html += "</label></li>";
            });
            listEl.innerHTML = html ||
                '<li class="suggest-row refused"><span class="suggest-body">' +
                '<div class="suggest-name">No tool here fits this target</div>' +
                '<div class="suggest-refusal"><strong>Refused, cannot be run:</strong> ' +
                "this repository has no tool for that target type.</div></span></li>";

            const notes = (result.notes || []).slice();
            if (refused > 0) {
                notes.unshift(refused + " refused " + (refused === 1 ? "row is" : "rows are") + " not run.");
            }
            noteEl.innerText = notes.join(" ");
            noteEl.className = "suggest-note" + (notes.length ? " warn" : "");
            listEl.addEventListener("change", updateButton);
            updateButton();
        }

        /* What the perspective did to this panel, in one line: the rows that answer a
         * question it names, out of the rows shown. It is a count about the argument,
         * so it never says anything about whether a row may run. */
        function perspectiveLine(perspective) {
            if (!perspective || !perspective.counts) {
                return "";
            }
            const counts = perspective.counts;
            /* Two denominators, both named: the questions this target type is asked,
             * and the questions the perspective holds across every type it covers. */
            const kinds = (perspective.target_types || []).length;
            return "\n" + (perspective.name || perspective.id) +
                ": " + counts.answering_a_question + " of " + counts.rows +
                " rows answer a question it names, " + counts.questions_answered +
                " of " + counts.questions_named + " questions it asks about this target" +
                (kinds ? " (it asks " + (perspective.questions_total || counts.questions_named) +
                    " across " + kinds + " target types)" : "");
        }

        function ticked() {
            return items.filter(function (item) {
                const box = document.getElementById("suggest-pick-" + item.id);
                return box && box.checked && item.runnable;
            });
        }

        function updateButton() {
            const count = ticked().length;
            runEl.disabled = count === 0;
            runEl.innerText = count ? "Run " + count + " ticked" : "Run ticked";
        }

        async function runTicked() {
            const picked = ticked();
            if (!picked.length || !outputEl || !window.arsenal) {
                return;
            }
            runEl.disabled = true;
            outputEl.style.display = "block";
            const program = programHandle();
            let text = "";
            for (let index = 0; index < picked.length; index++) {
                const item = picked[index];
                text += "== " + (item.name || item.id) + " (" + (index + 1) + "/" + picked.length + ")\n";
                outputEl.innerText = text + "Executing...";
                let res;
                try {
                    res = await window.arsenal.fetch("/api/run_tool/" + encodeURIComponent(item.id), {
                        method: "POST",
                        body: JSON.stringify({ args: item.argv, program: program })
                    });
                } catch (error) {
                    text += "request failed: " + error.message + "\n\n";
                    continue;
                }
                const data = res.data || {};
                if (settings.onResult) {
                    settings.onResult(text, data);
                }
                if (!res.ok || data.status !== "ok" || !data.result) {
                    text += (window.arsenal.errorText(data) || ("Request failed (HTTP " + res.status + ")")) + "\n";
                    if (res.status === 401 || res.status === 403 || res.status === 429) {
                        text += "Stopped here: the gate refused this run, so the tools after it were not started.\n";
                        break;
                    }
                    text += "\n";
                    continue;
                }
                const run = data.result;
                const scope = window.arsenal.authorizationText(data);
                text += (scope ? scope + "\n" + "=".repeat(60) + "\n" : "");
                text += (run.stdout || "") + (run.stderr ? "\n[STDERR]\n" + run.stderr : "") + "\n\n";
                outputEl.innerText = text;
            }
            outputEl.innerText = text || "(no output)";
            if (settings.onResult) {
                settings.onResult(text, null);
            }
            updateButton();
        }

        runEl.addEventListener("click", runTicked);
        if (targetEl) {
            targetEl.addEventListener("input", schedule);
        }
        if (programEl) {
            programEl.addEventListener("input", schedule);
        }
        document.addEventListener("arsenal:program", schedule);
        document.addEventListener("arsenal:attested", schedule);
        if (target()) {
            schedule();
        }
        return { refresh: load, target: target };
    }

    window.ArsenalSuggestions = { mount: mount };
})();

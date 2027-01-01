"""The review page. It only accepts requests from trusted localhost hosts."""

import os
import secrets
import signal
import threading
import webbrowser
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, Response, abort, jsonify, render_template, request

from pqshift import ai as ai_mod, antigravity, claude_login, drafter, milestones, plan, ranking, review, target
from pqshift.steps import Trail
from pqshift.workspace import ERRORS, Workspace

WILDCARD_HOSTS = {"", "0.0.0.0", "::", "*"}


def _host_name(raw: str) -> str:
    if not raw:
        return ""
    try:
        parsed = urlsplit(f"//{raw.strip()}")
    except ValueError:
        return ""
    return (parsed.hostname or "").lower()


def _allowed_hosts(bind_host: str = "127.0.0.1", extra: set[str] | None = None) -> set[str]:
    hosts = {"127.0.0.1", "localhost", "::1"}
    if bind_host and bind_host not in WILDCARD_HOSTS:
        hosts.add(_host_name(bind_host) or bind_host.lower())
    if extra:
        hosts.update(_host_name(h) or h.strip().lower() for h in extra if h and h != "*")
    raw_env = os.environ.get("PQSHIFT_ALLOW_HOSTS", "")
    for item in raw_env.split(","):
        cleaned = _host_name(item) or item.strip().lower()
        if cleaned and cleaned != "*":
            hosts.add(cleaned)
    return hosts


def create_app(
    where: str = "",
    ai: str = "auto",
    run_tests: bool | None = None,
    model: str = "",
    host: str = "127.0.0.1",
    allowed_hosts: set[str] | None = None,
) -> Flask:
    app = Flask(__name__)
    app.config["TOKEN"] = secrets.token_urlsafe(32)
    app.config["MAX_CONTENT_LENGTH"] = 1_000_000
    allowlist = _allowed_hosts(host, allowed_hosts)

    spaces: dict[str, Workspace] = {}  # holds the open project under "now"
    opening = {"running": False, "message": "", "error": "", "target": ""}
    jobs: dict[str, dict] = {}
    trails: dict[str, Trail] = {}  # the steps of each job, and of the project being opened under ""
    approving: dict[str, Trail] = {}  # the steps of each approval that is running
    ai_setup = {"running": False, "phase": "idle", "message": "", "error": ""}
    ai_triage = {"running": False, "message": "", "error": ""}
    ai_login = {
        "running": False,
        "provider": "antigravity",
        "phase": "idle",
        "mode": "code" if antigravity.is_headless() else "browser",
        "login_id": "",
        "auth_url": "",
        "message": "",
        "code_submitted": False,
        "error": "",
    }
    active_login: dict[str, object] = {"session": None, "cancelled": False}
    active_setup: dict[str, object] = {"id": "", "cancelled": False}
    ai_mode = {"now": "antigravity" if ai == "agy" else ai}  # --ai, until someone chooses on the page
    ai_found: dict[str, ai_mod.AIStatus] = {}  # the last login check of each AI
    ai_probe = threading.Lock()
    state_cache: dict[str, object] = {"key": None, "body": None}
    approvals: dict[str, int] = {"count": 0}
    lock = threading.RLock()

    def found_ai(refresh: bool = False) -> dict[str, ai_mod.AIStatus]:
        with ai_probe:
            incomplete = ai_mode["now"] != "off" and not (set(ai_mod.NAMES) <= set(ai_found))
            if refresh or not ai_found or incomplete:
                ai_found.update(ai_mod.providers(ai_mode["now"]))
            return dict(ai_found)

    def use_ai(status: ai_mod.AIStatus | None = None) -> None:
        """Point the open project at the AI to use now, after a login or a new choice."""
        if status is not None:
            with ai_probe:
                ai_found[ai_mod.side(status.provider)] = status
        chosen = ai_mod.pick(ai_mode["now"], found_ai())
        with lock:
            now = spaces.get("now")
            mode_now = ai_mode["now"]
        if now is None:
            return
        unread = now.needs_triage
        now.ai_mode = mode_now
        now.bind_ai(chosen)
        with lock:
            if spaces.get("now") is not now or opening["running"] or not (now.ask and unread) or ai_triage["running"]:
                return
            ai_triage.update(running=True, message="", error="")
        threading.Thread(target=_run_triage, args=(now,), daemon=True).start()

    def _run_triage(now: Workspace) -> None:
        def report_progress(message: str) -> None:
            with lock:
                if spaces.get("now") is now:
                    ai_triage["message"] = message

        try:
            now.triage_ai(report_progress)
        except ERRORS as err:
            with lock:
                if spaces.get("now") is now:
                    ai_triage["error"] = str(err)
        except Exception:
            app.logger.exception("Post-login triage failed")
            with lock:
                if spaces.get("now") is now:
                    ai_triage["error"] = "AI triage stopped because of an error. Refer to the pqshift terminal for the data."
        finally:
            with lock:
                ai_triage["running"] = False

    def current_ai(refresh: bool = False) -> dict:
        found = found_ai(refresh)
        mode = ai_mode["now"]
        with lock:
            now = spaces.get("now")
            setup_snap = dict(ai_setup)
            login_snap = dict(ai_login)
        st = now.ai_status if now is not None and not refresh else ai_mod.pick(mode, found)
        chosen = ai_mod.preferred() if mode == "auto" else ai_mod.side(mode)
        return {
            "providers": [
                {
                    "id": name, "name": ai_mod.NAMES[name], "label": each.label, "installed": each.installed,
                    "logged_in": each.logged_in, "account": each.account, "message": each.message,
                    "chosen": name == chosen, "in_use": st.logged_in and ai_mod.side(st.provider) == name,
                }
                for name, each in found.items()
            ],
            "provider": st.provider,
            "label": st.label,
            "installed": st.installed,
            "logged_in": st.logged_in,
            "account": st.account,
            "message": st.message,
            "standing_in_for": st.standing_in_for,
            "headless": antigravity.is_headless(),
            "setup_running": setup_snap["running"],
            "login_running": login_snap["running"],
            "login_error": login_snap["error"],
        }

    def space() -> Workspace:
        with lock:
            if "now" not in spaces:
                raise review.ReviewError("Open a project before you do this.")
            return spaces["now"]

    def start_opening(link: str) -> None:
        with lock:
            if opening["running"]:
                raise review.ReviewError("A scan is in progress.")
            if ai_setup["running"] or ai_login["running"] or ai_triage["running"]:
                raise review.ReviewError("AI reads files, or a sign-in is in progress. Open the project after that is complete.")
            if any(job["running"] for job in jobs.values()):
                raise review.ReviewError("AI writes new code now. Open a different project after AI stops.")
            if approvals["count"] > 0:
                raise review.ReviewError("An approval is in progress. Open a different project after it is complete.")
            opening.update(running=True, message="Starting", error="", target=link)
            trails[""] = Trail()
        threading.Thread(target=_open, args=(link,), daemon=True).start()

    def _open(link: str) -> None:
        def report_progress(message: str) -> None:
            with lock:
                opening["message"] = message

        with lock:
            trail = trails[""] = Trail(report_progress)
        try:
            opened = Workspace(link, ai_mode["now"], run_tests, trail, model=model)
            with lock:
                for path in jobs:
                    trails.pop(path, None)
                jobs.clear()
                spaces["now"] = opened
            with ai_probe:
                if ai_found and ai_mod.pick(ai_mode["now"], ai_found) != opened.ai_status:
                    ai_found.clear()  # a login changed since the last check
        except ERRORS as error:
            trail.fail()
            with lock:
                opening["error"] = str(error)
        except Exception:
            app.logger.exception("Opening failed")
            trail.fail()
            with lock:
                opening["error"] = "The scan stopped because of an error. Refer to the pqshift terminal for the data."
        finally:
            with lock:
                opening["running"] = False

    app.config["OPEN"] = start_opening

    @app.before_request
    def only_this_page():
        # Approving changes source code, so other websites and hosts must not be able to call this.
        if _host_name(request.host) not in allowlist:
            abort(403)
        if request.method == "POST":
            origin = request.headers.get("Origin")
            referer = request.headers.get("Referer")
            if origin is not None:
                try:
                    parsed = urlsplit(origin.strip())
                except ValueError:
                    abort(403)
                if (
                    parsed.scheme not in ("http", "https")
                    or parsed.username or parsed.password
                    or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                    or (parsed.hostname or "").lower() not in allowlist
                ):
                    abort(403)
            elif referer is not None:
                try:
                    parsed = urlsplit(referer.strip())
                except ValueError:
                    abort(403)
                if parsed.scheme not in ("http", "https") or parsed.username or parsed.password or (parsed.hostname or "").lower() not in allowlist:
                    abort(403)
            sent = request.headers.get("X-Pqshift-Token", "")
            if not secrets.compare_digest(sent.encode(), app.config["TOKEN"].encode()):
                abort(403)

    @app.after_request
    def lock_down(response):
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(Exception)
    def explain(error):
        if isinstance(error, ERRORS):
            return jsonify(error=str(error)), 409
        if hasattr(error, "code"):
            return jsonify(error=error.description), error.code
        app.logger.exception("Unexpected error")
        return jsonify(error="An error occurred. Refer to the pqshift terminal for the data."), 500

    @app.get("/")
    def page():
        ws_dir = os.environ.get("PQSHIFT_WORKSPACE_ROOT", "").strip() or "/workspace"
        ws_path = Path(ws_dir)
        in_docker = target.in_docker()
        workspace = ws_dir if ws_path.is_dir() and ws_path.resolve() != target.SAMPLE.resolve() else ""
        hide_sample = in_docker and bool(workspace) and (ws_path / "bank" / "kyc.py").is_file()
        sample = str(target.SAMPLE) if target.SAMPLE.is_dir() and not hide_sample else ""
        return render_template(
            "index.html",
            token=app.config["TOKEN"],
            sample=sample,
            workspace=workspace,
            in_docker=in_docker,
        )

    @app.get("/favicon.ico")
    def no_icon():
        return "", 204

    def with_steps() -> tuple[dict, dict]:
        """The opening project and the jobs, with the steps of those that run or failed. Call it with the lock held."""
        def add(key: str, job: dict) -> dict:
            return job | {"steps": trails[key].view() if key in trails and (job["running"] or job["error"]) else []}

        return add("", opening), {path: add(path, job) for path, job in jobs.items()}

    @app.get("/api/state")
    def state():
        with lock:
            opening_snap, jobs_snap = with_steps()
            approving_snap = {path: trail.view() for path, trail in approving.items()}
            approving_versions = tuple(sorted((path, trail.version) for path, trail in approving.items()))
            running = (
                opening["running"]
                or bool(approving)
                or ai_triage["running"]
                or ai_setup["running"]
                or ai_login["running"]
                or any(job["running"] for job in jobs.values())
            )
            versions = tuple(sorted((path, trail.version) for path, trail in trails.items()))
            setup_snap = dict(ai_setup)
            login_snap = dict(ai_login)
            triage_snap = dict(ai_triage)
            now = spaces.get("now")
        ai_info = current_ai()
        if now is None:
            return jsonify(
                project=None, opening=opening_snap, ai=ai_info, ai_setup=setup_snap, ai_login=login_snap,
                ai_triage=triage_snap, items=[], jobs={}, approving=approving_snap, log=[], log_intact=True, milestones=None,
            )
        with now._lock:
            stamp = now.reviews.cache_stamp()
            cache_key = (
                id(now),
                date.today().isoformat(),
                now.project.milestones,
                now.project.policy.migration_years,
                stamp,
                tuple(sorted(now.approved_paths())),
                tuple((s.path, s.legacy_only, s.step, s.review_note, s.action, s.draftable, s.reason, len(s.findings), tuple(s.algorithms)) for s in now.report.sites),
                (len(now.report.waiting), len(now.report.leave), len(now.report.done), len(now.report.other)),
                tuple(sorted(now.project.assets.keys())),
                tuple(sorted((k, v.data, v.sensitivity, v.protect_years, v.exposure, v.stored, v.owner, v.source) for k, v in now.project.guesses.items())),
                now.note,
                bool(now.ask),
                now.project.run_tests,
                tuple(sorted(ai_info.items())),
                versions,
                approving_versions,
                tuple((k, v) for k, v in sorted(opening_snap.items()) if k != "steps"),
                tuple((path, tuple((k, v) for k, v in sorted(job.items()) if k != "steps")) for path, job in sorted(jobs_snap.items())),
                tuple(sorted(setup_snap.items())),
                tuple(sorted(login_snap.items())),
                tuple(sorted(triage_snap.items())),
            )
            with lock:
                if not running and state_cache["key"] == cache_key and state_cache["body"] is not None:
                    return app.response_class(state_cache["body"], mimetype="application/json")
            project = now.project
            ranked = now.ranked
            headline = plan.headline(ranked, now.report)
            aside = _aside(now)
            note = now.note
            can_draft = bool(now.ask)
            project_name = now.project.name
            run_tests = now.project.run_tests
            reviews = now.reviews
            ranked_items = [(item, _item(now, item, None)) for item in ranked]

        latest_map = reviews.latest_by_path()
        items, listed = [], set()
        for item, view in ranked_items:
            listed.add(item.site.path)
            view["draft"] = _draft_view(latest_map.get(item.site.path))
            items.append(view)
        for record in latest_map.values():
            if reviews.is_applied(record) and record["path"] not in listed:
                items.append(_clean_item(now, record))
        approved_paths = {
            path
            for path, rec in latest_map.items()
            if reviews.is_applied(rec)
        }
        ms = milestones.evaluate(project, ranked, approved_paths=approved_paths)
        entries, intact = reviews.history()
        resp = jsonify(
            project=project_name, headline=headline, note=note, opening=opening_snap,
            ai=ai_info, ai_setup=setup_snap, ai_login=login_snap, ai_triage=triage_snap,
            can_draft=can_draft, run_tests=run_tests, items=items, aside=aside,
            log=entries[::-1], log_intact=intact, jobs=jobs_snap, approving=approving_snap, milestones=ms,
        )
        with lock:
            if not running and spaces.get("now") is now and now.reviews.cache_stamp() == stamp:
                state_cache["key"] = cache_key
                state_cache["body"] = resp.get_data()
        return resp

    @app.get("/api/jobs")
    def job_list():
        ai_info = current_ai()
        with lock:
            opening_snap, jobs_snap = with_steps()
            return jsonify(
                jobs=jobs_snap,
                opening=opening_snap,
                approving={path: trail.view() for path, trail in approving.items()},
                ai_setup=dict(ai_setup),
                ai_login=dict(ai_login),
                ai_triage=dict(ai_triage),
                ai=ai_info,
            )

    @app.get("/api/ai/status")
    def ai_status():
        return jsonify(current_ai(refresh=True))

    @app.post("/api/ai/setup")
    def ai_setup_start():
        body = _json_body()
        force = body.get("force", False)
        if type(force) is not bool:
            abort(400, "force must be true or false.")
        with lock:
            if ai_setup["running"] or ai_login["running"]:
                raise review.ReviewError("An installation or a sign-in is in progress.")
            if opening["running"]:
                raise review.ReviewError("A scan is in progress. Do this again after it is complete.")
            setup_id = secrets.token_urlsafe(16)
            active_setup.update(id=setup_id, cancelled=False)
            ai_setup.update(running=True, phase="downloading", message="pqshift looks for Antigravity.", error="")
            snap = dict(ai_setup)
        threading.Thread(target=_run_setup, args=(setup_id, force), daemon=True).start()
        return jsonify(snap), 202

    def _run_setup(setup_id: str, force: bool) -> None:
        def setup_active() -> bool:
            return active_setup["id"] == setup_id and not active_setup["cancelled"]

        def report_progress(message: str) -> None:
            with lock:
                if not setup_active():
                    return
                ai_setup["message"] = message
                low = message.lower()
                if "verifying" in low:
                    ai_setup["phase"] = "verifying"
                elif "installing" in low:
                    ai_setup["phase"] = "extracting"

        try:
            antigravity.install(progress=report_progress, force=force, cancel_check=lambda: not setup_active())
            with lock:
                if not setup_active():
                    return
            st = antigravity.probe()
            with lock:
                if not setup_active():
                    return
            use_ai(st)
            with lock:
                if setup_active():
                    ai_setup.update(running=False, phase="done", message="Antigravity is installed.", error="")
        except ERRORS as error:
            with lock:
                if active_setup["id"] != setup_id:
                    return
                if active_setup["cancelled"]:
                    ai_setup.update(running=False, phase="cancelled", message="", error="")
                else:
                    ai_setup.update(running=False, phase="error", message=str(error), error=str(error))
        except Exception:
            app.logger.exception("Antigravity setup failed")
            with lock:
                if active_setup["id"] != setup_id:
                    return
                if active_setup["cancelled"]:
                    ai_setup.update(running=False, phase="cancelled", message="", error="")
                else:
                    ai_setup.update(
                        running=False, phase="error",
                        message="The installation of Antigravity stopped because of an error. Refer to the pqshift terminal for the data.",
                        error="The installation of Antigravity stopped because of an error. Refer to the pqshift terminal for the data.",
                    )

    @app.post("/api/ai/login")
    def ai_login_start():
        body = _json_body()
        provider = body.get("provider", "antigravity")
        no_browser = body.get("no_browser")
        auto_install = body.get("auto_install", True)
        if not isinstance(provider, str) or provider not in ai_mod.NAMES:
            abort(400, "provider must be antigravity or claude.")
        if no_browser is not None and type(no_browser) is not bool:
            abort(400, "no_browser must be true, false, or null.")
        if type(auto_install) is not bool:
            abort(400, "auto_install must be true or false.")
        use_code = antigravity.is_headless() if no_browser is None else no_browser

        with lock:
            if ai_login["running"] or ai_setup["running"]:
                raise review.ReviewError("An installation or a sign-in is in progress.")
            if opening["running"]:
                raise review.ReviewError("A scan is in progress. Do this again after it is complete.")
            if provider == "claude":
                claude_login.find()  # says how to get Claude Code if it's missing
            elif not antigravity.find_agy() and not auto_install:
                raise review.ReviewError("Antigravity is not installed.")
            login_id = secrets.token_urlsafe(16)
            active_login["cancelled"] = False
            active_login["session"] = None
            ai_setup["error"] = ""
            ai_login.update(
                running=True,
                provider=provider,
                phase="starting",
                mode="code" if use_code else "browser",
                login_id=login_id,
                auth_url="",
                message=f"The {ai_mod.NAMES[provider]} sign-in starts.",
                code_submitted=False,
                error="",
            )
            snap = dict(ai_login)
        threading.Thread(target=_run_login, args=(login_id, provider, use_code, auto_install), daemon=True).start()
        return jsonify(snap), 202

    def _run_login(login_id: str, provider: str, use_code: bool, auto_install: bool) -> None:
        def login_active() -> bool:
            return ai_login.get("login_id") == login_id and not active_login["cancelled"]

        def report_install(message: str) -> None:
            with lock:
                if not login_active():
                    return
                ai_login["message"] = message
                ai_setup["message"] = message

        def on_session_update(snap: dict) -> None:
            with lock:
                if not login_active():
                    return
                # Keep running=True until workspace credentials finish binding after success.
                is_done = snap["phase"] == "done"
                ai_login.update(
                    phase="verifying" if is_done else snap["phase"],
                    mode=snap["mode"],
                    auth_url=snap["auth_url"],
                    message=snap["message"],
                    code_submitted=snap["code_submitted"],
                    error=snap["error"],
                )
                if snap["phase"] in ("error", "cancelled"):
                    ai_login["running"] = False

        try:
            exe = claude_login.find() if provider == "claude" else antigravity.find_agy()
            if not exe:
                if not auto_install:
                    raise review.ReviewError("Antigravity is not installed.")
                with lock:
                    if not login_active():
                        return
                    ai_login.update(phase="installing", message="pqshift downloads Antigravity.")
                    ai_setup.update(running=True, phase="downloading", message="pqshift downloads Antigravity.", error="")
                exe = str(antigravity.install(
                    progress=report_install,
                    cancel_check=lambda: not login_active(),
                ))
                with lock:
                    if not login_active():
                        return
                    ai_setup.update(running=False, phase="done", message="Antigravity is installed.", error="")
            with lock:
                if not login_active():
                    return

            if provider == "antigravity" and not use_code and getattr(antigravity.login, "__module__", "") != "pqshift.antigravity":
                with lock:
                    if not login_active():
                        return
                    ai_login.update(phase="browser_waiting", message="Sign in to Google in your browser.")
                st = antigravity.login(no_browser=False)
            else:
                kind = claude_login.ClaudeLoginSession if provider == "claude" else antigravity.LoginSession
                session = kind(exe, no_browser=use_code, on_update=on_session_update)
                with lock:
                    if not login_active():
                        return
                    active_login["session"] = session
                session.start()
                st = session.wait()

            with lock:
                if not login_active():
                    return
            use_ai(st)
            with lock:
                if login_active():
                    ai_login.update(
                        running=False,
                        phase="done",
                        auth_url="",
                        error="",
                        message=f"You are signed in as {st.account}." if st.account else f"You are signed in to {ai_mod.NAMES[provider]}.",
                    )
        except ERRORS as error:
            with lock:
                if ai_login.get("login_id") == login_id and ai_setup["running"]:
                    ai_setup.update(
                        running=False,
                        phase="cancelled" if active_login["cancelled"] else "error",
                        message="" if active_login["cancelled"] else str(error),
                        error="" if active_login["cancelled"] else str(error),
                    )
                if ai_login.get("login_id") == login_id and not active_login["cancelled"]:
                    ai_login.update(running=False, phase="error", auth_url="", error=str(error), message=str(error))
        except Exception:
            app.logger.exception("Sign-in failed")
            msg = f"The {ai_mod.NAMES[provider]} sign-in did not complete. Refer to the pqshift terminal for the data."
            with lock:
                if ai_login.get("login_id") == login_id and ai_setup["running"]:
                    ai_setup.update(
                        running=False,
                        phase="cancelled" if active_login["cancelled"] else "error",
                        message="" if active_login["cancelled"] else msg,
                        error="" if active_login["cancelled"] else msg,
                    )
                if ai_login.get("login_id") == login_id and not active_login["cancelled"]:
                    ai_login.update(running=False, phase="error", auth_url="", error=msg, message=msg)
        finally:
            with lock:
                if ai_login.get("login_id") == login_id:
                    active_login["session"] = None
                    if ai_setup["running"]:
                        ai_setup["running"] = False
                    ai_login["running"] = False

    @app.post("/api/ai/login/code")
    def ai_login_code():
        code = _field("code")
        body = _json_body()
        req_id = body.get("login_id", "")
        if req_id and not isinstance(req_id, str):
            abort(400, "login_id must be a string.")
        with lock:
            if not ai_login["running"] or (req_id and req_id != ai_login["login_id"]):
                raise review.ReviewError("This sign-in is not active. Start the sign-in again.")
            session = active_login.get("session")
        if session is None:
            raise review.ReviewError("The sign-in does not accept a code now.")
        session.submit_code(code)
        with lock:
            return jsonify(dict(ai_login))

    @app.post("/api/ai/login/cancel")
    def ai_login_cancel():
        body = _json_body()
        req_id = body.get("login_id", "")
        if req_id and not isinstance(req_id, str):
            abort(400, "login_id must be a string.")
        with lock:
            if req_id and ai_login["login_id"] and req_id != ai_login["login_id"]:
                raise review.ReviewError("This sign-in is not active. Start the sign-in again.")
            active_login["cancelled"] = True
            active_setup["cancelled"] = True
            session = active_login.get("session")
            active_login["session"] = None
            ai_setup.update(running=False, phase="cancelled" if ai_setup["running"] else ai_setup["phase"], message="", error="")
            ai_login.update(running=False, phase="cancelled", auth_url="", error="", message="You stopped the sign-in.")
            snap = dict(ai_login)
        if session is not None:
            session.cancel()
        return jsonify(snap)

    @app.post("/api/ai/choose")
    def ai_choose():
        """Save which AI to use first. It replaces whatever --ai said."""
        provider = _field("provider")
        if provider not in ai_mod.NAMES:
            abort(400, "provider must be antigravity or claude.")
        with lock:
            if opening["running"]:
                raise review.ReviewError("A scan is in progress. Do this again after it is complete.")
            if ai_setup["running"] or ai_login["running"] or ai_triage["running"]:
                raise review.ReviewError("AI reads files, or a sign-in is in progress. Do this again after that is complete.")
            changed = ai_mode["now"] != "auto"
            ai_mode["now"] = "auto"
        ai_mod.prefer(provider)
        if changed:
            found_ai(refresh=True)
        use_ai()
        return jsonify(current_ai())

    @app.get("/plan.md")
    def plan_file():
        now = space()
        name = "".join(c if c.isalnum() or c in "-_" else "-" for c in now.project.name)
        return Response(
            now.plan(), mimetype="text/markdown", headers={"Content-Disposition": f'attachment; filename="pqshift-plan-{name}.md"'},
        )

    @app.post("/api/open")
    def open_project():
        start_opening(_field("target"))
        with lock:
            return jsonify(with_steps()[0]), 202

    @app.post("/api/draft")
    def draft():
        path = _field("path").replace("\\", "/")
        allow = _json_body().get("run_tests")
        if allow is not None and type(allow) is not bool:
            abort(400, "run_tests must be true or false.")
        now = space()
        with lock:
            if opening["running"]:
                raise review.ReviewError("A scan is in progress. Do this again after it is complete.")
            if ai_triage["running"]:
                raise review.ReviewError("AI reads files now. Do this again after it is complete.")
        now.site(path)
        with lock:
            if opening["running"]:
                raise review.ReviewError("A scan is in progress. Do this again after it is complete.")
            if ai_triage["running"]:
                raise review.ReviewError("AI reads files now. Do this again after it is complete.")
            if jobs.get(path, {}).get("running"):
                raise review.ReviewError(f"AI already writes new code for {path}.")
            if path in approving:
                raise review.ReviewError(f"The approval of {path} is in progress.")
            jobs[path] = {"running": True, "message": "Starting", "error": ""}
            job_snap = jobs[path] | {"steps": []}
        threading.Thread(target=_draft, args=(now, path, allow), daemon=True).start()
        return jsonify(job_snap), 202

    def _draft(now: Workspace, path: str, allow: bool | None) -> None:
        def report_progress(message: str) -> None:
            with lock:
                if path in jobs:
                    jobs[path]["message"] = message

        with lock:
            trail = trails[path] = Trail(report_progress)
        try:
            now.draft(path, allow, trail)
        except ERRORS as error:
            trail.fail()
            with lock:
                if path in jobs:
                    jobs[path]["error"] = str(error)
            if isinstance(error.__cause__ or error, ai_mod.AIError):  # the login may have expired, so show that
                found_ai(refresh=True)
                use_ai()
        except Exception:
            app.logger.exception("Drafting failed")
            trail.fail()
            with lock:
                if path in jobs:
                    jobs[path]["error"] = "AI stopped because of an error. Refer to the pqshift terminal for the data."
        finally:
            with lock:
                if path in jobs:
                    jobs[path]["running"] = False

    @app.post("/api/approve")
    def approve():
        draft_id, reviewer, sha256 = _field("draft"), _field("reviewer"), _field("sha256")
        with lock:
            if opening["running"]:
                raise review.ReviewError("A scan is in progress. Do this again after it is complete.")
            if ai_triage["running"]:
                raise review.ReviewError("AI reads files now. Do this again after it is complete.")
            now = space()
            approvals["count"] += 1
        path, trail = "", Trail()
        try:
            path = now.reviews.get(draft_id)["path"]
            trail.expect("check", "apply")
            with lock:
                if jobs.get(path, {}).get("running"):
                    raise review.ReviewError(f"AI already writes new code for {path}.")
                if path in approving:
                    raise review.ReviewError(f"The approval of {path} is in progress.")
                approving[path] = trail
            now.approve(draft_id, reviewer, sha256, trail)
        finally:
            with lock:
                approvals["count"] -= 1
                if approving.get(path) is trail:
                    del approving[path]
        return jsonify(ok=True)

    @app.post("/api/reject")
    def reject():
        space().reviews.reject(_field("draft"), _field("reviewer"), _field("reason"))
        return jsonify(ok=True)

    return app


def _json_body() -> dict:
    raw = request.get_json(silent=True)
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        abort(400, "JSON body must be an object.")
    return raw


def _field(name: str) -> str:
    value = _json_body().get(name)
    if not isinstance(value, str):
        abort(400, f"Missing {name}.")
    return value


def _draft_view(record: dict | None) -> dict | None:
    if not record:
        return None
    keep = (
        "id", "status", "created", "summary", "look_closely_at", "before_release", "checks",
        "attempts", "failures", "source", "after_sha256", "reviewer", "decided", "reason",
        "steps",
    )
    return {k: record[k] for k in keep if k in record} | {
        "written_by": review.written_by(record), "diff": review.diff(record), "also": [edit["path"] for edit in record.get("edits", [])],
    }


def _item(space: Workspace, item: ranking.Ranked, latest: dict | None) -> dict:
    site, asset = item.site, item.asset
    display_step = f"{site.review_note}. {site.step}" if site.review_note else site.step
    return {
        "path": site.path, "score": item.score, "band": "Upgraded" if site.legacy_only else item.band,
        "data": asset.data, "owner": asset.owner, "algorithms": site.algorithms, "step": display_step,
        "becomes": drafter.becomes(site, space.project.policy) if site.draftable else [],
        "review_note": site.review_note, "action": site.action,
        "draftable": site.draftable, "upgraded": site.legacy_only, "tests": space.test_command(site.path) if site.draftable else "",
        "parts": [vars(part) for part in item.parts],
        "findings": [{"file": f.file, "line": f.line, "algorithm": f.algorithm, "snippet": f.snippet} for f in site.findings[:40]],
        "facts": {
            "sensitivity": asset.sensitivity, "exposure": asset.exposure, "described": asset.declared,
            "until": date.today().year + space.project.policy.migration_years + asset.protect_years,
            "quantum_year": space.project.policy.quantum_year, "signs_only": not site.harvestable,
        },
        "draft": _draft_view(latest),
    }


def _clean_item(space: Workspace, record: dict) -> dict:
    """An upgraded file the scanner has nothing left to say about."""
    asset = space.project.asset(record["path"])
    return {
        "path": record["path"], "score": 0, "band": "Upgraded", "data": asset.data, "owner": asset.owner,
        "algorithms": [], "becomes": [], "step": "", "action": "", "draftable": False, "upgraded": True, "tests": "",
        "parts": [], "findings": [], "facts": None, "draft": _draft_view(record),
    }


def _aside(space: Workspace) -> list[dict]:
    """Everything the scan saw that isn't work for this project."""
    report = space.report
    waiting = [{"text": reason, "files": paths[:50], "count": len(paths)} for reason, paths in plan.groups(report.waiting)]
    return [
        {"title": f"Other companies must change these ({len(report.waiting)})", "rows": waiting},
        {"title": f"Already post-quantum ({len(report.done)})",
         "rows": [{"text": f.message, "files": [f"{f.file}, line {f.line}"], "count": 1} for f in report.done[:50]]},
        {"title": f"AI recommends no change ({len(report.leave)})",
         "rows": [{"text": s.step, "files": [s.path], "count": 1} for s in report.leave]},
        {"title": f"Other security problems ({len(report.other)})",
         "rows": [{"text": f.message, "files": [f"{f.file}, line {f.line}"], "count": 1} for f in report.other[:50]]},
    ]


def serve(where: str, port: int, ai: str, open_browser: bool = True, model: str = "", host: str = "127.0.0.1") -> None:
    app = create_app(where, ai, model=model, host=host)
    display_host = "127.0.0.1" if host in WILDCARD_HOSTS else host
    address = f"http://{display_host}:{port}"
    extra = f"  (listening on {host}:{port})" if host in WILDCARD_HOSTS else ""
    print(f"Review page: {address}{extra}  (Ctrl+C to stop)", flush=True)
    if where:
        app.config["OPEN"](where)
    browser_timer = None
    if open_browser and not antigravity.is_headless():
        browser_timer = threading.Timer(1.0, webbrowser.open, [address])
        browser_timer.start()

    def _cleanup(_signum, _frame):
        raise SystemExit(0)

    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, getattr(signal, "SIGTERM", None)):
            if sig is not None:
                signal.signal(sig, _cleanup)
    try:
        app.run(host=host, port=port, threaded=True)
    finally:
        if browser_timer is not None:
            browser_timer.cancel()
        antigravity.cancel_active_logins()

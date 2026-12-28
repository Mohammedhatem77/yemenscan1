#!/usr/bin/env python3
"""
Applies YemenScan's Safe Crawl Guard (read-only crawling, zero form submissions)
to Wapiti 3.3.2 upstream packages.
"""
import os
import sys
import py_compile

def apply_patch(target_dir: str):
    print(f"[*] Applying YemenScan Safe Crawl Guard patch to: {target_dir}")

    # 1. parsers/commandline.py
    cmd_file = os.path.join(target_dir, "parsers/commandline.py")
    with open(cmd_file, "r", encoding="utf-8") as f:
        cmd_content = f.read()

    target1 = """    parser.add_argument(
        "--skip-crawl",
        action="store_true",
        help="Don't resume the scanning process, attack URLs scanned during a previous session"
    )"""

    replacement1 = """    parser.add_argument(
        "--skip-crawl",
        action="store_true",
        help="Don't resume the scanning process, attack URLs scanned during a previous session"
    )

    parser.add_argument(
        "--no-form-submission",
        action="store_true",
        default=False,
        dest="no_form_submission",
        help="Disallow form submissions and non-idempotent HTTP methods during crawl (Safe/Read-only Profile)"
    )"""

    if '"--no-form-submission"' in cmd_content:
        print("  [=] parsers/commandline.py already patched")
    elif target1 in cmd_content:
        cmd_content = cmd_content.replace(target1, replacement1)
        with open(cmd_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(cmd_content)
        print("  [+] Patched parsers/commandline.py")
    else:
        print("  [-] Note: target1 not found in commandline.py")

    # 2. net/classes.py
    classes_file = os.path.join(target_dir, "net/classes.py")
    with open(classes_file, "r", encoding="utf-8") as f:
        classes_content = f.read()

    target2 = """    headers: Optional[dict] = None
    drop_cookies: bool = False"""

    replacement2 = """    headers: Optional[dict] = None
    drop_cookies: bool = False
    allow_form_submission: bool = True
    allowed_methods: Optional[set] = None"""

    if target2 in classes_content:
        classes_content = classes_content.replace(target2, replacement2)
        with open(classes_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(classes_content)
        print("  [+] Patched net/classes.py")
    else:
        print("  [-] Note: target2 already patched or not found in classes.py")

    # 3. net/crawler.py
    crawler_file = os.path.join(target_dir, "net/crawler.py")
    with open(crawler_file, "r", encoding="utf-8") as f:
        crawler_content = f.read()

    target3_1 = """        client.max_redirects = 5
        return cls(configuration.base_request, client, configuration.timeout)"""

    replacement3_1 = """        client.max_redirects = 5
        crawler = cls(configuration.base_request, client, configuration.timeout)
        crawler.allow_form_submission = getattr(configuration, "allow_form_submission", True)
        crawler.allowed_methods = getattr(configuration, "allowed_methods", None)
        return crawler"""

    target3_2 = """    async def async_send(
            self,
            request: web.Request,
            headers: dict = None,
            follow_redirects: bool = False,
            stream: bool = False,
            timeout: float = None
    ) -> Response:
        if request.method == "GET":"""

    replacement3_2 = """    async def async_send(
            self,
            request: web.Request,
            headers: dict = None,
            follow_redirects: bool = False,
            stream: bool = False,
            timeout: float = None
    ) -> Response:
        method = (request.method or "GET").upper()
        if hasattr(self, "allowed_methods") and self.allowed_methods is not None:
            if method not in self.allowed_methods:
                raise RuntimeError(f"HTTP method {method} blocked by safe crawl policy")
        if hasattr(self, "allow_form_submission") and not self.allow_form_submission:
            if getattr(request, "post_params", None) or getattr(request, "file_params", None):
                raise RuntimeError("Form submission / request body blocked by safe crawl policy")

        if request.method == "GET":"""

    target3_3 = """        try:
            final_httpx_request = self._client.build_request(
                method,
                form.path,"""

    replacement3_3 = """        method_str = (method or "GET").upper()
        if hasattr(self, "allowed_methods") and self.allowed_methods is not None:
            if method_str not in self.allowed_methods:
                raise RuntimeError(f"HTTP method {method_str} blocked by safe crawl policy")
        if hasattr(self, "allow_form_submission") and not self.allow_form_submission:
            if post_params or file_params or content:
                raise RuntimeError("Form submission / request body blocked by safe crawl policy")

        try:
            final_httpx_request = self._client.build_request(
                method,
                form.path,"""

    if target3_1 in crawler_content and target3_2 in crawler_content and target3_3 in crawler_content:
        crawler_content = crawler_content.replace(target3_1, replacement3_1).replace(target3_2, replacement3_2).replace(target3_3, replacement3_3)
        with open(crawler_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(crawler_content)
        print("  [+] Patched net/crawler.py")
    else:
        print("  [-] Note: target3 already patched or not found in crawler.py")

    # 4. net/explorer.py
    explorer_file = os.path.join(target_dir, "net/explorer.py")
    with open(explorer_file, "r", encoding="utf-8") as f:
        explorer_content = f.read()

    target4_1 = """        self._max_tasks = min(parallelism, 32)

    @property"""

    replacement4_1 = """        self._max_tasks = min(parallelism, 32)
        self.allow_form_submission = getattr(crawler_configuration, "allow_form_submission", True)
        self.allowed_methods = getattr(crawler_configuration, "allowed_methods", None)
        self.telemetry_tracker = None
        self.blocked_crawler_request_count = 0
        self.blocked_method_counts = defaultdict(int)

    def record_blocked_request(self, method: str):
        self.blocked_crawler_request_count += 1
        m = (method or "UNKNOWN").upper()
        self.blocked_method_counts[m] += 1
        if self.telemetry_tracker:
            self.telemetry_tracker(m)

    @property"""

    target4_2 = """            for form in html.iter_forms():
                for form_request in form.to_requests():
                    # TODO: apply bad_params filtering in form URLs
                    if self._scope.check(form_request):"""

    replacement4_2 = """            for form in html.iter_forms():
                for form_request in form.to_requests():
                    method = (form_request.method or "GET").upper()
                    if (
                        not self.allow_form_submission
                        or (self.allowed_methods is not None and method not in self.allowed_methods)
                    ):
                        self.record_blocked_request(method)
                        continue

                    # TODO: apply bad_params filtering in form URLs
                    if self._scope.check(form_request):"""

    target4_3 = """            resource_url = request.url

            try:
                response: Response = await self._crawler.async_send(request, stream=True)"""

    replacement4_3 = """            resource_url = request.url

            method = (request.method or "GET").upper()
            if self.allowed_methods is not None and method not in self.allowed_methods:
                self.record_blocked_request(method)
                logging.warning("[!] Method %s blocked by safe crawl guard: %s", method, resource_url)
                return False, [], None

            if not self.allow_form_submission and (request.post_params or request.file_params):
                self.record_blocked_request(method)
                logging.warning("[!] Form submission/body blocked by safe crawl guard: %s", resource_url)
                return False, [], None

            try:
                response: Response = await self._crawler.async_send(request, stream=True)"""

    if target4_1 in explorer_content and target4_2 in explorer_content and target4_3 in explorer_content:
        explorer_content = explorer_content.replace(target4_1, replacement4_1).replace(target4_2, replacement4_2).replace(target4_3, replacement4_3)
        with open(explorer_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(explorer_content)
        print("  [+] Patched net/explorer.py")
    else:
        print("  [-] Note: target4 already patched or not found in explorer.py")

    # 5. controller/wapiti.py
    ctrl_file = os.path.join(target_dir, "controller/wapiti.py")
    with open(ctrl_file, "r", encoding="utf-8") as f:
        ctrl_content = f.read()

    target5_1 = """        self.detailed_report_level = 0
        self._headless_mode = "no"
        self._wait_time = 2.
        self._buffer = []"""

    replacement5_1 = """        self.detailed_report_level = 0
        self._headless_mode = "no"
        self._wait_time = 2.
        self._buffer = []
        self.allow_form_submission = True
        self.allowed_methods = None
        self.blocked_crawler_request_count = 0
        self.blocked_method_counts = {}"""

    target5_methods = """    def refresh_logging(self):"""

    replacement5_methods = """    def set_safe_crawl(self, no_form_submission: bool = True):
        self.allow_form_submission = not no_form_submission
        if no_form_submission:
            self.allowed_methods = {"GET", "HEAD"}
        else:
            self.allowed_methods = None
        self.crawler_configuration.allow_form_submission = self.allow_form_submission
        self.crawler_configuration.allowed_methods = self.allowed_methods

    def record_blocked_request(self, method: str):
        self.blocked_crawler_request_count += 1
        m = (method or "UNKNOWN").upper()
        self.blocked_method_counts[m] = self.blocked_method_counts.get(m, 0) + 1

    def get_crawl_telemetry(self):
        return {
            "crawl_policy": "read_only" if not self.allow_form_submission else "standard",
            "allowed_http_methods": sorted(list(self.allowed_methods)) if self.allowed_methods else ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            "form_submission_enabled": self.allow_form_submission,
            "blocked_crawler_request_count": self.blocked_crawler_request_count,
            "blocked_method_counts": self.blocked_method_counts
        }

    def refresh_logging(self):"""

    target5_2 = """            explorer.qs_limit = SCAN_FORCE_VALUES[self._scan_force]
            explorer.load_saved_state(self.persister.output_file[:-2] + "pkl")"""

    replacement5_2 = """            explorer.qs_limit = SCAN_FORCE_VALUES[self._scan_force]
            explorer.allow_form_submission = self.allow_form_submission
            explorer.allowed_methods = self.allowed_methods
            explorer.telemetry_tracker = self.record_blocked_request
            explorer.load_saved_state(self.persister.output_file[:-2] + "pkl")"""

    target5_3 = """        self.report_gen.set_report_info(
            target=self.base_request.url,
            scope=self.target_scope.name,
            date=gmtime(),
            version=f"Wapiti {WAPITI_VERSION}",
            auth=self._auth_state,
            crawled_pages=crawled_pages,
            crawled_pages_nbr=await self.count_resources(),
            detailed_report_level=self.detailed_report_level
        )"""

    replacement5_3 = """        crawl_telemetry = self.get_crawl_telemetry()
        self.report_gen.set_report_info(
            target=self.base_request.url,
            scope=self.target_scope.name,
            date=gmtime(),
            version=f"Wapiti {WAPITI_VERSION}",
            auth=self._auth_state,
            crawled_pages=crawled_pages,
            crawled_pages_nbr=await self.count_resources(),
            detailed_report_level=self.detailed_report_level,
            **crawl_telemetry
        )"""

    if target5_1 in ctrl_content and target5_methods in ctrl_content and target5_2 in ctrl_content and target5_3 in ctrl_content:
        ctrl_content = ctrl_content.replace(target5_1, replacement5_1).replace(target5_methods, replacement5_methods).replace(target5_2, replacement5_2).replace(target5_3, replacement5_3)
        with open(ctrl_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(ctrl_content)
        print("  [+] Patched controller/wapiti.py")
    else:
        print("  [-] Note: target5 already patched or not found in controller/wapiti.py")

    # 6. report/reportgenerator.py
    rep_file = os.path.join(target_dir, "report/reportgenerator.py")
    with open(rep_file, "r", encoding="utf-8") as f:
        rep_content = f.read()

    target6 = """    def set_report_info(
        self,
        target: str,
        scope,
        date,
        version,
        auth,
        crawled_pages: list,
        crawled_pages_nbr: int,
        detailed_report_level: int
    ):
        \"\"\"Set the information about the scan\"\"\"
        self._infos["target"] = target
        self._infos["date"] = time.strftime("%a, %d %b %Y %H:%M:%S +0000", date)
        self._infos["version"] = version
        self._infos["scope"] = scope
        self._infos["auth"] = auth
        self._infos["crawled_pages_nbr"] = crawled_pages_nbr
        if detailed_report_level in (1, 2):
            self._infos["crawled_pages"] = crawled_pages
        self._infos["detailed_report_level"] = detailed_report_level
        self._date = date"""

    replacement6 = """    def set_report_info(
        self,
        target: str,
        scope,
        date,
        version,
        auth,
        crawled_pages: list,
        crawled_pages_nbr: int,
        detailed_report_level: int,
        **extra_infos
    ):
        \"\"\"Set the information about the scan\"\"\"
        self._infos["target"] = target
        self._infos["date"] = time.strftime("%a, %d %b %Y %H:%M:%S +0000", date)
        self._infos["version"] = version
        self._infos["scope"] = scope
        self._infos["auth"] = auth
        self._infos["crawled_pages_nbr"] = crawled_pages_nbr
        if detailed_report_level in (1, 2):
            self._infos["crawled_pages"] = crawled_pages
        self._infos["detailed_report_level"] = detailed_report_level
        self._date = date
        for k, v in extra_infos.items():
            self._infos[k] = v"""

    if target6 in rep_content:
        rep_content = rep_content.replace(target6, replacement6)
        with open(rep_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(rep_content)
        print("  [+] Patched report/reportgenerator.py")
    else:
        print("  [-] Note: target6 already patched or not found in reportgenerator.py")

    # 7. main/wapiti.py
    main_file = os.path.join(target_dir, "main/wapiti.py")
    with open(main_file, "r", encoding="utf-8") as f:
        main_content = f.read()

    target7 = """    wap = Wapiti(base_request, scope=args.scope, session_dir=args.store_session, config_dir=args.store_config)

    await configure_wapiti_basic_settings(wap, args)"""

    replacement7 = """    wap = Wapiti(base_request, scope=args.scope, session_dir=args.store_session, config_dir=args.store_config)

    no_form_sub = (
        getattr(args, "no_form_submission", False)
        or os.getenv("WAPITI_NO_FORM_SUBMISSION") == "1"
        or os.getenv("WAPITI_SAFE_CRAWL") == "1"
    )
    if no_form_sub:
        wap.set_safe_crawl(True)
    else:
        wap.set_safe_crawl(False)

    await configure_wapiti_basic_settings(wap, args)"""

    if target7 in main_content:
        main_content = main_content.replace(target7, replacement7)
        with open(main_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(main_content)
        print("  [+] Patched main/wapiti.py")
    else:
        print("  [-] Note: target7 already patched or not found in main/wapiti.py")

    # 8. net/intercepting_explorer.py — Headless MITM scope guard + safe click/method guard
    intercept_file = os.path.join(target_dir, "net/intercepting_explorer.py")
    with open(intercept_file, "r", encoding="utf-8") as f:
        intercept_content = f.read()

    t8_import = "from mitmproxy.http import Request as MitmRequest"
    r8_import = "from mitmproxy.http import Request as MitmRequest, Response as MitmResponse"

    t8_addon = """class MitmFlowToWapitiRequests:
    def __init__(self, data_queue: asyncio.Queue, headers: httpx.Headers, scope: Scope, drop_cookies: bool = False):
        self._queue = data_queue
        self._headers = headers
        self._drop_cookies = drop_cookies
        self._scope = scope

    async def request(self, flow):
        for key, value in self._headers.items():
            # This will use our user-agent too
            flow.request.headers[key] = value

    async def response(self, flow):
        if flow.request.method.upper() == "CONNECT":
            return"""

    r8_addon = """class MitmFlowToWapitiRequests:
    def __init__(self, data_queue: asyncio.Queue, headers: httpx.Headers, scope: Scope, drop_cookies: bool = False, stats: Optional[dict] = None, allowed_methods: Optional[set] = None):
        self._queue = data_queue
        self._headers = headers
        self._drop_cookies = drop_cookies
        self._scope = scope
        self._stats = stats if stats is not None else {}
        self._allowed_methods = allowed_methods

    async def request(self, flow):
        method = flow.request.method.upper()
        if method != "CONNECT" and not self._scope.check(flow.request.pretty_url):
            self._stats["blocked_out_of_scope"] = self._stats.get("blocked_out_of_scope", 0) + 1
            logging.warning("[!] Headless out-of-scope request blocked: %s", flow.request.pretty_url)
            flow.response = MitmResponse.make(
                403,
                b"YemScan headless scope guard: out-of-scope request blocked",
                {"content-type": "text/plain"},
            )
            return
        if self._allowed_methods is not None and method not in self._allowed_methods:
            self._stats["blocked_method"] = self._stats.get("blocked_method", 0) + 1
            logging.warning("[!] Headless method %s blocked by safe crawl guard: %s", method, flow.request.pretty_url)
            flow.response = MitmResponse.make(
                403,
                b"YemScan headless safety guard: HTTP method blocked",
                {"content-type": "text/plain"},
            )
            return
        for key, value in self._headers.items():
            # This will use our user-agent too
            flow.request.headers[key] = value

    async def response(self, flow):
        if flow.request.method.upper() == "CONNECT" or not self._scope.check(flow.request.pretty_url):
            return"""

    t8_proxy = """        proxy: Optional[str] = None,
        drop_cookies: bool = False,
):"""
    r8_proxy = """        proxy: Optional[str] = None,
        drop_cookies: bool = False,
        stats: Optional[dict] = None,
        allowed_methods: Optional[set] = None,
):"""

    t8_proxy_add = "    master.addons.add(MitmFlowToWapitiRequests(data_queue, headers, scope, drop_cookies))"
    r8_proxy_add = "    master.addons.add(MitmFlowToWapitiRequests(data_queue, headers, scope, drop_cookies, stats=stats, allowed_methods=allowed_methods))"

    t8_click_sig = "async def click_in_webpage(page, request: Request, wait_time: float, timeout: float):"
    r8_click_sig = "async def click_in_webpage(page, request: Request, wait_time: float, timeout: float, allow_form_submission: bool = True):"

    t8_click_loop = """            try:
                await button.click(timeout=timeout * 1000)"""
    r8_click_loop = """            if not allow_form_submission:
                try:
                    if await button.evaluate("el => el.type === 'submit' || !!el.closest('form')"):
                        continue
                except PlaywrightError:
                    continue
            try:
                await button.click(timeout=timeout * 1000)"""

    t8_launch_sig = """        visibility: str = "hidden",
        wait_time: float = 2.,
        max_depth: int = 20,
):"""
    r8_launch_sig = """        visibility: str = "hidden",
        wait_time: float = 2.,
        max_depth: int = 20,
        allow_form_submission: bool = True,
):"""

    t8_click_call = "await click_in_webpage(page, request, wait_time, timeout=crawler.timeout.connect)"
    r8_click_call = "await click_in_webpage(page, request, wait_time, timeout=crawler.timeout.connect, allow_form_submission=allow_form_submission)"

    t8_init = """        self._headless_task = None
        self._mitm_task = None
        self._queue = None"""
    r8_init = """        self._headless_task = None
        self._mitm_task = None
        self._queue = None
        self._proxy_stats: Dict[str, int] = {}"""

    t8_launch_call = """                proxy=self._proxy,
                drop_cookies=self._drop_cookies,
            )"""
    r8_launch_call = """                proxy=self._proxy,
                drop_cookies=self._drop_cookies,
                stats=self._proxy_stats,
                allowed_methods=getattr(self, "allowed_methods", None),
            )"""

    t8_explore_call = """                    visibility=self._headless,
                    wait_time=self._wait_time,
                    max_depth=self._max_depth,
                )"""
    r8_explore_call = """                    visibility=self._headless,
                    wait_time=self._wait_time,
                    max_depth=self._max_depth,
                    allow_form_submission=getattr(self, "allow_form_submission", True),
                )"""

    t8_clean = """        self._final_cookies = await self._mitm_task
        await self._crawler.close()"""
    r8_clean = """        self._final_cookies = await self._mitm_task
        if self._proxy_stats:
            log_blue(
                "[+] Headless safety guard blocked {} out-of-scope request(s) and {} disallowed method(s).",
                self._proxy_stats.get("blocked_out_of_scope", 0),
                self._proxy_stats.get("blocked_method", 0),
            )
        await self._crawler.close()"""

    anchors8 = (
        t8_import, t8_addon, t8_proxy, t8_proxy_add, t8_click_sig,
        t8_click_loop, t8_launch_sig, t8_click_call, t8_init,
        t8_launch_call, t8_explore_call, t8_clean,
    )
    if all(a in intercept_content for a in anchors8):
        for old, new in zip(anchors8, (
            r8_import, r8_addon, r8_proxy, r8_proxy_add, r8_click_sig,
            r8_click_loop, r8_launch_sig, r8_click_call, r8_init,
            r8_launch_call, r8_explore_call, r8_clean,
        )):
            intercept_content = intercept_content.replace(old, new)
        with open(intercept_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(intercept_content)
        print("  [+] Patched net/intercepting_explorer.py")
    else:
        missing8 = [a.splitlines()[0] for a in anchors8 if a not in intercept_content]
        print(f"  [-] Note: intercepting_explorer.py anchors not matched: {missing8}")

    # 9. SPA Headless Crawling Enhancements (safe overlay dismissal, JSON charset handling, 401/403 JSON capture, hash route discovery)
    with open(intercept_file, "r", encoding="utf-8") as f:
        spa_content = f.read()

    t9_json = '    if enctype == "application/json":'
    r9_json = '    if enctype.split(";")[0].strip().lower() == "application/json":'

    t9_4xx = """        if 400 <= flow.response.status_code < 500:
            # Those are certainly broken links, and we don't want to deal with that
            return"""
    r9_4xx = """        resp_ct_low = flow.response.headers.get("Content-Type", "").lower()
        if 400 <= flow.response.status_code < 500:
            if not (flow.response.status_code in (401, 403) and "json" in resp_ct_low):
                # Those are certainly broken links, and we don't want to deal with that
                return"""

    t9_headless = '                headless=visibility == "hidden",'
    r9_headless = '                headless=visibility != "visible",'

    t9_wait = """                                await page.wait_for_load_state(
                                    "networkidle",
                                    timeout=wait_time * 1000
                                )"""
    r9_wait = """                                await page.wait_for_load_state(
                                    "networkidle",
                                    timeout=max(float(wait_time or 2.0), 5.0) * 1000
                                )"""

    t9_helper_anchor = "MAX_BUTTONS_PER_PAGE = 10"
    r9_helper_anchor = """MAX_BUTTONS_PER_PAGE = 10
MAX_SPA_HASH_ROUTES = 15


async def _dismiss_spa_overlays(page, wait_time: float):
    \"\"\"Safely dismiss common non-form welcome/cookie modal overlays before capturing SPA DOM.\"\"\"
    selectors = (
        "button.close-dialog",
        ".cc-dismiss",
        "mat-dialog-container button[aria-label*='close' i]",
        "mat-dialog-container button[aria-label*='dismiss' i]",
        "[aria-label='Close Welcome Banner' i]",
        "button[aria-label='Close' i]",
    )
    dismissed = 0
    for sel in selectors:
        if dismissed >= 3:
            break
        try:
            btns = await page.query_selector_all(sel)
        except PlaywrightError:
            continue
        for btn in btns:
            if dismissed >= 3:
                break
            try:
                is_form_btn = await btn.evaluate("el => el.type === 'submit' || !!el.closest('form')")
                if is_form_btn:
                    continue
                if await btn.is_visible():
                    await btn.click(timeout=1500)
                    dismissed += 1
            except PlaywrightError:
                continue
    if dismissed > 0:
        try:
            await page.wait_for_load_state("networkidle", timeout=min(max(float(wait_time or 2.0), 2.0), 4.0) * 1000)
        except PlaywrightError:
            pass


async def _extract_spa_hash_urls(page, base_url: str):
    \"\"\"Extract in-page SPA hash routes (`href='#/...'` and Angular `[routerlink]`).\"\"\"
    try:
        raw_routes = await page.evaluate(
            \"\"\"() => {
                const out = new Set();
                document.querySelectorAll('a[href^="#/"], [routerlink]').forEach(el => {
                    const h = el.getAttribute('href') || '';
                    const rl = el.getAttribute('routerlink') || '';
                    if (h.startsWith('#/')) out.add(h);
                    else if (rl && rl.length < 80 && !rl.includes('*')) {
                        out.add(rl.startsWith('/') ? ('#' + rl) : ('#/' + rl));
                    }
                });
                return Array.from(out).slice(0, 25);
            }\"\"\"
        )
    except PlaywrightError:
        return []
    base_no_frag = base_url.split("#", 1)[0].rstrip("/")
    urls = []
    for r in (raw_routes or []):
        rs = str(r or "").strip()
        if rs.startswith("#/"):
            urls.append(base_no_frag + "/" + rs)
    return urls"""

    t9_visited_init = "            to_explore_set = set(to_explore)"
    r9_visited_init = """            to_explore_set = set(to_explore)
            visited_spa_fragments = set()"""

    t9_page_capture = """                            page_source = await page.content()
                            await click_in_webpage(page, request, wait_time, timeout=crawler.timeout.connect, allow_form_submission=allow_form_submission)"""
    r9_page_capture = """                            await _dismiss_spa_overlays(page, wait_time)
                            page_source = await page.content()
                            if request.link_depth < max_depth and len(visited_spa_fragments) < MAX_SPA_HASH_ROUTES:
                                for hash_url in await _extract_spa_hash_urls(page, request.url):
                                    if hash_url in visited_spa_fragments or len(visited_spa_fragments) >= MAX_SPA_HASH_ROUTES:
                                        continue
                                    if not scope.check(hash_url):
                                        continue
                                    visited_spa_fragments.add(hash_url)
                                    h_req = Request(hash_url, link_depth=request.link_depth + 1)
                                    to_explore.append(h_req)
                            await click_in_webpage(page, request, wait_time, timeout=crawler.timeout.connect, allow_form_submission=allow_form_submission)"""

    spa_pairs = [
        (t9_json, r9_json),
        (t9_4xx, r9_4xx),
        (t9_headless, r9_headless),
        (t9_wait, r9_wait),
        (t9_helper_anchor, r9_helper_anchor),
        (t9_visited_init, r9_visited_init),
        (t9_page_capture, r9_page_capture),
    ]
    if "async def _dismiss_spa_overlays(" in spa_content:
        print("  [=] net/intercepting_explorer.py SPA enhancements already applied")
    elif all(old in spa_content for old, _ in spa_pairs):
        for old, new in spa_pairs:
            spa_content = spa_content.replace(old, new, 1)
        with open(intercept_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(spa_content)
        print("  [+] Patched net/intercepting_explorer.py with SPA headless crawling enhancements")
    else:
        missing9 = [old.splitlines()[0] for old, _ in spa_pairs if old not in spa_content]
        print(f"  [-] Note: SPA anchors not matched in intercepting_explorer.py: {missing9}")

    # Compile all patched files
    for f in [
        "parsers/commandline.py",
        "net/classes.py",
        "net/crawler.py",
        "net/explorer.py",
        "net/intercepting_explorer.py",
        "controller/wapiti.py",
        "report/reportgenerator.py",
        "main/wapiti.py"
    ]:
        p = os.path.join(target_dir, f)
        py_compile.compile(p, doraise=True)

    print("[*] Successfully applied patch and verified syntax compilation.")

if __name__ == "__main__":
    t_dir = sys.argv[1] if len(sys.argv) > 1 else "/usr/local/lib/python3.13/site-packages/wapitiCore"
    apply_patch(t_dir)

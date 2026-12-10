"""Run the native macOS GlobalProtect SAML login helper."""

import argparse
import signal
import ssl
import sys
import xml.etree.ElementTree as ET
from base64 import b64decode
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from ..errors import ActionFailed, Problem
from . import login

COOKIE_FIELDS = ("prelogin-cookie", "portal-userauthcookie")
OPENCONNECT_OS = {"Linux": "linux-64", "Mac": "mac-intel", "Windows": "win"}
PRELOGIN_PATH = {
    "portal": "global-protect/prelogin.esp",
    "gateway": "ssl-vpn/prelogin.esp",
}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="GlobalProtect SAML login in a native macOS window",
        allow_abbrev=False,
    )
    parser.add_argument("server", help="GlobalProtect portal or gateway host")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--gateway", dest="entry", action="store_const", const="gateway")
    group.add_argument("--portal", dest="entry", action="store_const", const="portal")
    parser.set_defaults(entry="portal")
    parser.add_argument("--clientos", choices=sorted(OPENCONNECT_OS), default="Linux")
    parser.add_argument(
        "--no-cookies", action="store_true", help="accepted for compatibility"
    )
    return parser.parse_args(argv)


def prelogin(
    args: argparse.Namespace, *, opener=urlopen
) -> tuple[str | None, str | None]:
    """Ask the server how to log in and return either a URL or a POST page."""
    endpoint = f"https://{args.server}/{PRELOGIN_PATH[args.entry]}"
    form = {
        "tmp": "tmp",
        "kerberos-support": "yes",
        "ipv6-support": "yes",
        "clientVer": 4100,
        "clientos": args.clientos,
    }
    request = Request(
        endpoint,
        data=urlencode(form).encode("ascii"),
        headers={
            "User-Agent": "PAN GlobalProtect",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    try:
        with opener(request, timeout=30) as response:
            data = response.read()
    except HTTPError as error:
        error.close()
        raise ActionFailed(
            Problem("prelogin", f"GlobalProtect prelogin returned HTTP {error.code}.")
        ) from None
    except OSError as error:
        cause = error.reason if isinstance(error, URLError) else error
        if isinstance(cause, ssl.SSLError):
            raise ActionFailed(
                Problem(
                    "prelogin-tls",
                    "GlobalProtect prelogin had a TLS error. "
                    "Check the certificate and the tunnel's legacy_tls setting.",
                )
            ) from None
        raise ActionFailed(
            Problem("prelogin", "Could not read the GlobalProtect prelogin response.")
        ) from None

    try:
        xml = ET.fromstring(data)
    except (ET.ParseError, LookupError, ValueError):
        raise ActionFailed(
            Problem("prelogin", "GlobalProtect prelogin returned invalid XML.")
        ) from None
    if xml.tag != "prelogin-response":
        raise ActionFailed(
            Problem("prelogin", "Expected a GlobalProtect prelogin response.")
        )
    if xml.findtext("status") not in (None, "Success"):
        raise ActionFailed(Problem("prelogin", "GlobalProtect prelogin failed."))
    method = xml.findtext("saml-auth-method")
    encoded = xml.findtext("saml-request") or ""
    if not method or not encoded.strip():
        raise ActionFailed(
            Problem(
                "prelogin",
                "Prelogin response has no SAML request. Try another --clientos.",
            )
        )
    try:
        saml_request = b64decode("".join(encoded.split()), validate=True).decode(
            "utf-8"
        )
    except ValueError:
        raise ActionFailed(
            Problem("prelogin", "Prelogin response has an invalid SAML request.")
        ) from None
    if method == "POST":
        return None, saml_request
    if method == "REDIRECT":
        return saml_request, None
    raise ActionFailed(
        Problem("prelogin", "Prelogin response has an unknown SAML method.")
    )


def _is_saml_field(name: str) -> bool:
    return name.startswith("saml-") or name in COOKIE_FIELDS


class _SAMLComments(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.values: dict[str, str] = {}

    def handle_comment(self, data: str) -> None:
        try:
            root = ET.fromstring(f"<root>{data}</root>")
        except ET.ParseError:
            return
        for element in root:
            if _is_saml_field(element.tag) and element.text:
                self.values[element.tag] = element.text


def saml_tags_in_html(html: str) -> dict[str, str]:
    """Collect SAML and cookie values from XML fragments in HTML comments."""
    parser = _SAMLComments()
    parser.feed(html)
    parser.close()
    return parser.values


def result_lines(args: argparse.Namespace, result: dict[str, str]) -> bytes:
    """Serialize the complete login result in the format accepted by the client."""
    cookie_name = next(field for field in COOKIE_FIELDS if result.get(field))
    server = result.get("server") or args.server
    values = {
        "HOST": f"https://{server}/{args.entry}:{cookie_name}",
        "USER": result["saml-username"],
        "COOKIE": result[cookie_name],
        "OS": OPENCONNECT_OS[args.clientos],
    }
    for name, value in values.items():
        if any(character in value for character in "'\r\n\0"):
            raise ActionFailed(
                Problem("login-result", f"Login result {name} has invalid characters.")
            )
    try:
        raw = login.canonical(login.LoginResult("globalprotect", values)) + b"\n"
    except UnicodeEncodeError:
        raise ActionFailed(
            Problem("login-result", "Login result output is not valid UTF-8.")
        ) from None
    login.parse(raw, {"kind": "globalprotect"})
    return raw


def run_login(
    args: argparse.Namespace, url: str | None, html: str | None
) -> dict[str, str]:
    """Show the login window and return the collected SAML result."""
    try:
        import objc
        from AppKit import (
            NSApplication,
            NSApplicationActivationPolicyRegular,
            NSBackingStoreBuffered,
            NSEvent,
            NSEventTypeApplicationDefined,
            NSWindow,
            NSWindowStyleMaskClosable,
            NSWindowStyleMaskMiniaturizable,
            NSWindowStyleMaskResizable,
            NSWindowStyleMaskTitled,
        )
        from Foundation import (
            NSURL,
            NSMakePoint,
            NSMakeRect,
            NSObject,
            NSRunLoop,
            NSRunLoopCommonModes,
            NSTimer,
            NSURLRequest,
        )
        from WebKit import (
            WKNavigationResponsePolicyAllow,
            WKWebsiteDataStore,
            WKWebView,
            WKWebViewConfiguration,
        )
    except ImportError:
        raise ActionFailed(
            Problem(
                "macos-extra", "Install tunnelholder[macos] to open the login window."
            )
        ) from None

    app = NSApplication.sharedApplication()

    def stop_event_loop():
        # Wake AppKit so app.run() returns to Python after stop_.
        app.stop_(None)
        wake = NSEvent.otherEventWithType_location_modifierFlags_timestamp_windowNumber_context_subtype_data1_data2_(  # noqa: E501
            NSEventTypeApplicationDefined, NSMakePoint(0, 0), 0, 0.0, 0, None, 0, 0, 0
        )
        app.postEvent_atStart_(wake, True)

    # PyObjC needs the block signature for this selector on the NSObject delegate.
    objc.registerMetaDataForSelector(
        b"NSObject",
        b"webView:decidePolicyForNavigationResponse:decisionHandler:",
        {
            "arguments": {
                4: {
                    "type": b"@?",
                    "callable": {
                        "retval": {"type": b"v"},
                        "arguments": {
                            0: {"type": b"^v"},
                            1: {"type": objc._C_NSInteger},
                        },
                    },
                },
            },
        },
    )

    class LoginDelegate(NSObject):
        def init(self):
            self = objc.super(LoginDelegate, self).init()
            self.result = {}
            self.complete = False
            self.closed = False
            return self

        @objc.python_method
        def record(self, values, page_url):
            if self.complete or self.closed:
                return
            values = {name: value for name, value in values.items() if value}
            if not values:
                return
            self.result.update(values, server=urlsplit(page_url).netloc)
            if self.result.get("saml-username") and any(
                self.result.get(field) for field in COOKIE_FIELDS
            ):
                self.complete = True
                stop_event_loop()

        def webView_decidePolicyForNavigationResponse_decisionHandler_(
            self, webview, navigation, handler
        ):
            try:
                response = navigation.response()
                if navigation.isForMainFrame() and hasattr(response, "allHeaderFields"):
                    headers = {
                        str(name).lower(): str(value)
                        for name, value in response.allHeaderFields().items()
                    }
                    values = {
                        name: value
                        for name, value in headers.items()
                        if _is_saml_field(name)
                    }
                    self.record(values, response.URL().absoluteString())
            finally:
                handler(WKNavigationResponsePolicyAllow)

        def webView_didFinishNavigation_(self, webview, navigation):
            page_url = webview.URL().absoluteString() if webview.URL() else ""
            if host := urlsplit(page_url).netloc:
                window.setTitle_(f"SAML Login ({host})")

            def body(result, error):
                if result:
                    self.record(saml_tags_in_html(str(result)), page_url)

            webview.evaluateJavaScript_completionHandler_(
                "document.documentElement.outerHTML", body
            )

        def windowWillClose_(self, notification):
            self.closed = True
            stop_event_loop()

    app.setActivationPolicy_(NSApplicationActivationPolicyRegular)
    style = (
        NSWindowStyleMaskTitled
        | NSWindowStyleMaskClosable
        | NSWindowStyleMaskMiniaturizable
        | NSWindowStyleMaskResizable
    )
    window = NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
        NSMakeRect(200, 200, 600, 700), style, NSBackingStoreBuffered, False
    )
    window.setReleasedWhenClosed_(False)
    window.setTitle_("SAML Login")
    config = WKWebViewConfiguration.alloc().init()
    config.setWebsiteDataStore_(WKWebsiteDataStore.nonPersistentDataStore())
    view = WKWebView.alloc().initWithFrame_configuration_(
        window.contentView().bounds(), config
    )
    delegate = LoginDelegate.alloc().init()
    view.setNavigationDelegate_(delegate)
    window.setDelegate_(delegate)
    window.setContentView_(view)
    window.makeKeyAndOrderFront_(None)
    app.activateIgnoringOtherApps_(True)

    if html is not None:
        view.loadHTMLString_baseURL_(
            html, NSURL.URLWithString_(f"https://{args.server}/")
        )
    else:
        view.loadRequest_(NSURLRequest.requestWithURL_(NSURL.URLWithString_(url)))

    interrupted = False

    def interrupt(signum, frame):
        nonlocal interrupted
        interrupted = True

    def check_interrupt(timer):
        if interrupted:
            stop_event_loop()

    # Run a Python callback while AppKit is idle so Python can dispatch SIGINT.
    timer = NSTimer.timerWithTimeInterval_repeats_block_(0.2, True, check_interrupt)
    previous = signal.signal(signal.SIGINT, interrupt)
    try:
        NSRunLoop.currentRunLoop().addTimer_forMode_(timer, NSRunLoopCommonModes)
        app.run()
    finally:
        signal.signal(signal.SIGINT, previous)
        timer.invalidate()
        window.orderOut_(None)
    if interrupted:
        raise KeyboardInterrupt
    if delegate.closed or not delegate.complete:
        raise ActionFailed(
            Problem(
                "login-cancelled", "Login window closed before a login result arrived."
            )
        )
    return delegate.result


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        url, html = prelogin(args)
        raw = result_lines(args, run_login(args, url, html))
    except ActionFailed as error:
        print(error, file=sys.stderr)
        return error.exit_code
    except KeyboardInterrupt:
        print("GlobalProtect login interrupted.", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(raw)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#  Open redirect after login via back_url
- Published: 22.12.2026 (Reported: 18.12.2026)
- Severity: Moderate (6,1) - `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`
- Software: [OpenProject](https://github.com/opf/openproject)
- Version: `<=18.0.2`
- References:
- - CVE: TBA
- - [GHSA-g286-c3jm-hf2p](https://github.com/opf/openproject/security/advisories/GHSA-g286-c3jm-hf2p)


## Summary

The `back_url` parameter on `/login` is validated by `RedirectPolicy`, which accepts any URL that has **no host**, even when it carries a URL scheme such as `http:/evil.example`. Browsers resolve `http:/evil.example` automatically to `http://evil.example/`. An attacker can therefore craft a link that points at a legitimate OpenProject instance but sends the victim on to an attacker-controlled site after login.

No authentication is required to craft the link, and the victim only has to click a link to the real OpenProject instance (and, if not yet logged in, sign in).

I was able to reproduce the vulnerability on version 18.0.2 and on the current `dev` branch (`edc0d8a3c3a`).

## Details

`RedirectPolicy#same_host` treats a URL whose host is `nil` as same-host. `URI.parse("http:/evil.example")` yields scheme `http`, host `nil` and path `/evil.example`, so the check passes.

```ruby
# app/policies/redirect_policy.rb
def valid?                                                     # line 48
  [
    :no_upper_levels,        # back_url must not contain '../'
    :path_has_slash,          # path must start with '/'
    :same_host,                  # <-- the flawed check
    :path_not_blacklisted,
    :matches_relative_root
  ].all? { |check| send(check) }
end

def same_host                                                  # line 121
  @requested_url.host.nil? || @requested_url.host == @current_host
end
```

The other checks do not stop it either:
- `path_has_slash` (in line 114) matches `\A/([^/]|\z)`, and the path `/evil.example` begins with a single slash, so it passes
- `no_upper_levels` (in line 106) only rejects `../`

The policy is reached through the standard post-login redirect (`redirect_back_or_default`), from:
- `AccountController#login` (`redirect_after_login`)
- `session[:back_url]` applied after login
- `/login/omniauth/<provider>?back_url=`
- the SAML `RelayState`

## Proof of concept

Against an instance served over HTTPS, send the victim:
```
https://openproject.example.com/login?back_url=http:/evil.example
```

The response (for a user who is already logged in, or immediately after they log in) is:
```
HTTP/1.1 302 Found
Location: http:/evil.example
```
The browser then navigates to `http://evil.example/`. 

On an instance served over plain HTTP, use the opposite scheme: `back_url=https:/evil.example`.

## Impact

Phishing. The crafted link points at the genuine OpenProject host, so it passes the scrutiny of users and link filters, but after login the victim lands on an attacker-controlled page (for example a fake "your session expired, please sign in again" form that harvests credentials). No chain to OAuth token theft was found, as Doorkeeper `redirect_uri` matching is exact with PKCE; the impact is limited to redirection and the phishing that follows.

## Credits
Discovered and reported by Jonas Ampferl of [Hacking Cult GmbH](https://hackingcult.de/).

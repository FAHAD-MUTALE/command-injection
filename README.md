# gen_payloads.py

A command line generator for OS command injection payload variations, built to speed up fuzzing during authorized penetration tests and bug bounty work.

Give it a base command such as `id` or `cat /etc/passwd` and it produces the syntactic variations that command can take when smuggled into a vulnerable sink: separators, subshells, backticks, filter evasion mutations, and out of band DNS/HTTP payloads for blind cases.

Only run this against systems you own or are explicitly authorized to test. That means a signed scope of work, your own lab, or an in scope bug bounty asset. Anything else is unauthorized access.

## Features

Context payloads: the full set of shell metacharacters and injection techniques. Semicolon, double ampersand, double pipe, single pipe, backticks, `$()`, newline injection, IFS substitution, null byte truncation.

`--bypass`: adds filter and WAF evasion mutations on top of the base set. Encoding, string splitting, globbing, whitespace substitution. Use this once you suspect there is sanitization in front of the sink.

`--bypass-only`: skips the standard payloads and only outputs the evasion mutations. Useful once injection is already confirmed and the problem is getting past a filter.

`--oob DOMAIN`: generates blind payloads that trigger a DNS or HTTP callback to a Collaborator or interactsh domain, for cases where the application never reflects output.

`--oob-cmd CMD`: exfiltrates the output of a specific command through the OOB channel using DNS subdomain labels, instead of just confirming the host can reach you.

`-o / --output FILE`: writes the list to a file instead of stdout so it can be loaded straight into Burp Intruder as a payload set.

## Usage

```bash
python3 gen_payloads.py "id"
python3 gen_payloads.py "cat /etc/passwd" -o payloads.txt

python3 gen_payloads.py "id" --bypass
python3 gen_payloads.py "id" --bypass-only

python3 gen_payloads.py --oob your-id.oastify.com
python3 gen_payloads.py --oob your-id.oastify.com -o oob_payloads.txt
python3 gen_payloads.py --oob your-id.oastify.com --oob-cmd "cat /etc/passwd"
```

## Deciding whether a feature is worth injecting at all

Running every payload against every parameter wastes time and makes noisy, low signal traffic. Before firing anything, ask what the feature actually does on the server, not what it looks like in the browser.

Command injection requires the application to pass your input, or something derived from it, into a shell or into a program that was invoked through a shell. That narrows candidates down to a specific shape of functionality. The question to ask for every feature is: does this feature's job description involve calling an external program, rather than just reading or writing data.

A feature is a strong candidate when it does any of the following server side:

It converts a file from one format to another. PDF generation, image resizing, video transcoding, document preview thumbnails. These routinely shell out to ImageMagick, ffmpeg, LibreOffice headless, or wkhtmltopdf because reimplementing that logic natively is not worth it for most teams.

It performs a network diagnostic. Ping, traceroute, DNS lookup, port check, "test connection" buttons on integration settings pages.

It touches the filesystem in a way tied to a name you control. Upload filename, export filename, "save report as", archive name. Filenames are a classic indirect vector because developers trust them more than they trust form fields.

It imports or exports bulk data. CSV import, bulk product upload, database backup and restore, log export.

It wraps a known CLI tool by name. If a feature is called "compress", "convert", "scan", "sync", "reindex", or "regenerate", there is a real chance a CLI binary sits behind it.

It is an admin or internal tool rather than a customer facing one. Admin panels get built fast, tested less, and are far more likely to include a raw "run this maintenance command" button than anything customer facing.

A feature is a weak candidate, and usually not worth early effort, when its entire job is reading or writing structured data without ever handing that data to an external program. Login forms, search boxes that just query a database, comment fields, profile editors, and cart logic almost never reach a shell. Those are SQLi, XSS, or SSTI territory, not command injection territory. Trying every classic command injection payload against a login field is a waste of a test window.

The reasoning, not the payload list, is what should decide where you spend time. The tool exists to speed up the part after you have already picked the right spot.

## Reading a feature through Burp before touching it

Browse the target normally with the proxy running and let history build up. Then look at the HTTP history with the question above in mind: does this request look like it is asking the server to call a program.

Below is what that looks like in practice, using example.com as a placeholder host. These are illustrative requests meant to show the shape of a real one, not captures from an actual target.

A weak candidate, a profile update, looks like this:

```
POST /account/profile HTTP/1.1
Host: example.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 42

display_name=John+Doe&bio=Hello+there
```

Nothing here asks the server to run a program. It is pure data storage. Low priority.

A strong candidate, an invoice export feature, looks like this:

```
POST /orders/48213/invoice/export HTTP/1.1
Host: example.com
Content-Type: application/json
Content-Length: 58

{"order_id":"48213","format":"pdf","filename":"invoice-48213"}
```

The presence of a format conversion and a filename field you can influence is the signal. The response confirms it is doing real work server side rather than returning a cached file:

```
HTTP/1.1 200 OK
Content-Type: application/pdf
Content-Disposition: attachment; filename="invoice-48213.pdf"

%PDF-1.4
...
```

That `filename` value reappearing in the `Content-Disposition` header, unmodified, tells you the server trusted what you sent and used it directly to name the generated file. That is exactly the kind of trust that command injection exploits. This is where you would load `gen_payloads.py` output into Intruder, positioning the payload inside the `filename` value.

Another strong candidate, a "test connection" button on an integration settings page, looks like this:

```
POST /admin/integrations/webhook/test HTTP/1.1
Host: example.com
Content-Type: application/json
Content-Length: 34

{"target_host":"partner.example.com"}
```

A parameter named `target_host` inside an endpoint called `test` is close to a textbook description of a feature that pings or curls a host server side. This is the kind of request worth sending straight to Repeater first, trying a single payload like `;id` or `$(id)` by itself before going to Intruder, just to see whether anything in the response or the timing changes.

For comparison, here is what the injected version of the invoice export request looks like, with a payload from the generator's output dropped into the filename field:

```
POST /orders/48213/invoice/export HTTP/1.1
Host: example.com
Content-Type: application/json
Content-Length: 66

{"order_id":"48213","format":"pdf","filename":"invoice-48213;id"}
```

If the server is vulnerable and reflects anything, you might see command output appear somewhere unexpected, such as inside the generated PDF's metadata, inside an error message, or as an extra line in a log export elsewhere in the app. If there is no reflection at all, that is when the OOB payloads matter: swap the filename for one of the `--oob` generated values and watch the Collaborator client for an incoming DNS or HTTP hit, which confirms execution even with a completely silent response.

## Simple workflow

Browse the application normally with Burp's proxy capturing everything, including admin or staff areas if they are in scope.

Go through HTTP history and shortlist requests whose job looks like calling an external program: file conversion, network diagnostics, filename controlled exports, bulk import and export, anything named after a CLI action.

For each shortlisted request, send it to Repeater first and try one or two payloads by hand, watching for reflected output, a changed status code, or an unusually long response time.

If a payload produces no visible signal but you still suspect the sink is real, switch to a time based payload such as a sleep command and measure the response time directly in Repeater.

If there is still no signal, generate OOB payloads for that parameter with `--oob` pointed at your Collaborator or interactsh domain, send them, and watch the listener instead of the response.

Once a sink is confirmed, send the request to Intruder, mark the vulnerable parameter as the payload position, and load the full generated list, starting with the base set and only adding `--bypass` if the base set gets blocked or sanitized.

Document the exact request, the exact payload, and the exact evidence of execution, whether that is reflected output, a timing delta, or a Collaborator hit, before moving on to the next candidate.

## Disclaimer

This tool is meant for authorized security testing, CTFs, and personal lab environments. You are responsible for complying with the law and the agreed scope of any target you test.

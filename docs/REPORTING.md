# Report exports

The Reporting Dashboard re-exports an existing JSON object report using the
shared report engine. It supports JSON, HTML, Markdown, CSV and optional PDF.
CSV produces separate findings, timeline, request/response and statistics
files. Install the `pdf` extra (`pip install -e ".[pdf]"`) to enable PDF output;
the exporter renders searchable, paginated tables without opening a browser.

The source is loaded read-only with a 5 MiB limit. Existing findings, timeline,
request/response records and statistics are retained where present. Assessment
`stages` become timeline entries, and assessment `results` become request /
response rows. Missing findings remain empty: this conversion does not infer
vulnerabilities from a completed, failed or timed-out request.

Each export is written to a new, uniquely named subdirectory under the selected
parent folder. The dashboard never overwrites the source report.

For assessment reports, **Verify linked hashes** compares declared SHA-256
digests for the trace, campaign snapshot and campaign event journal when those
links are present. Files must resolve within the selected report's directory.
The check can detect content changes or missing/out-of-directory artifacts; it
does not prove who created the report, establish completeness or confirm replay
equivalence. Reports without linked hashes are marked unavailable rather than
implicitly trusted.

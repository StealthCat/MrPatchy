# Distribution-upgrade badges in alert views

Part of #96 and #305. The Operations alert list and Activity → Alert delivery
show the shared upgrade badge when the loaded host summary reports an offered
distribution upgrade. Unknown and missing host summaries leave the server name
or ID visible without a badge. Rendering uses existing data and alert controls.

On main `357970b003e425d80e363081cd5e71a43529e259`, the browser regression found
zero badges for an available offer in Alert delivery. With this change, the
focused Chrome regression passed using a disposable HTTP fixture. Renders at
320, 768 and 1440 pixels showed the existing accessible badge without adding
horizontal overflow. The fixture also exercised unknown and missing hosts,
viewer access, paging, threshold writes and alert text escaping.

Security coverage search results are tracked separately in #2371. RPM-family
detection and any remaining server reference locations stay open. Next checkpoint
is the exact-head hosted Validate and CodeQL result.

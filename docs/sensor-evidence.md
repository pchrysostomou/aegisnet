# Investigating an alert with Zeek

Open an incident and select its rule ID in **Alerts in this case**. Each group on the alert page starts with an original Suricata event saved by the detector. A Zeek observation shows its sensor label, UID, recorded UTC time, endpoints and event and batch IDs. D-005 also shows the observed outbound bytes, the historical hourly mean, the firing threshold and the number of sampled baseline hours. A missing historical evidence field appears as *Unavailable*.

## Reviewing repeated periodic connections

In **Alerts in this case**, D-004 alerts with the same source IP and recorded primary destination IP and port share one expandable row. The summary shows how many alerts occurred, the highest individual alert severity and the time range across those alerts. Open the row to see every member’s event count and times, then select a rule link to inspect its sensor samples.

D-004 raises one alert per source, destination network and port each UTC day, and moves its *last seen* time forward while the connections go on. Several alerts for one destination therefore mean several days, or alerts stored by version 1 of the rule, which raised one an hour.

The alert detail shows the primary destination, connection count, mean interval, the rhythm that was recognised, the hour it was measured over and the last contact. It lists additional recorded destinations separately. A secondary destination can qualify in the same alert. Grouping it under the primary destination keeps each alert in one row. A different port, a different case or a missing primary endpoint keeps the alerts separate.

## Import native logs

An ingest principal can upload standard tab-separated Zeek ASCII logs with their original headers or one native JSON record per line. Use the same stable label for repeat uploads from the same sensor. In this example the token has ingest permission.

```sh
curl --fail-with-body -H "X-Ingest-Token: $INGEST_TOKEN" \
  --data-binary @conn.log "$API_URL/api/v1/ingest/zeek/conn?source_label=border-a"
curl --fail-with-body -H "X-Ingest-Token: $INGEST_TOKEN" \
  --data-binary @dns.log "$API_URL/api/v1/ingest/zeek/dns?source_label=border-a"
```

The default asynchronous response identifies the batch. Read its status at `/api/v1/ingest/batches/{batch_id}`. For small files add `&mode=sync`. Existing upload quotas and file, line and timestamp limits apply. TSV headers consume the line budget. Batch counts include data rows and rejected input. For a registered dataset use format `zeek_conn` or `zeek_dns` and the normal checksum-verified import.

## Reading a match

For each saved event the lookup takes up to five Zeek candidates, closest in time first. A candidate needs the same directional IP addresses, ports, transport protocol and event type within one millisecond. Suricata flows use the flow start. DNS also requires the same question name, case-insensitively, and type. Reverse-direction responses, asymmetric routing and clock skew can leave observations unmatched. Separate sensor placements can also see identical tuples. Check the source label and time before attributing an observation.

Suricata supplies detector event counts, outbound baselines and case severity. Importing Zeek before or after EVE leaves these values unchanged. Zeek connection rows display their own origin IP byte counter (`orig_ip_bytes`). In the demo scenario one connection has 419,430,400 bytes to server in Suricata and 415,236,096 origin IP bytes in Zeek. These counters measure different protocol layers. Reimporting a projected native record with the same sensor label counts as a duplicate.

`make demo-scenario` includes a synthetic companion connection for the D-005 sample. The independent two-sensor measurement and the conditions under which D-005 actually judged traffic are recorded in [the evaluation](evaluation.md).

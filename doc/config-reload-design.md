# Suricata 8.0.5 configuration and live reload design

Baseline `suricata-8.0.5` at `5611b60c6172fe4204cd69a9c9d466b6632dd0c7`. This is a design pass for the existing Suricata process. The proposed command has no implementation in this branch.

## At a glance

| Current position | Group examples | Main cost |
|---|---|---|
| Stock controls already exist | Rule files and variables, individual memory caps, log file reopen | Existing controls have specific scope. Group reload needs its own validation and outcome. |
| Narrow changes to running owners | Stats cadence, validated memory cap by owner, output flush cadence when already enabled | Small code surface. Most work is validation, wakeup, or readback. |
| Feasible with a real cutover | Detection grouping, flow timeouts, flow spare target, tunnel port sets, selected EVE options | Engine or policy generation changes. Existing-flow deadlines and readers need explicit handling. |
| Migration or restart | Parser registration, live table sizes and keys, process/thread topology, broad output changes | Existing objects own configuration-derived state. Some state can be migrated and some history cannot be recovered. |

## 1. Parameter inventory

Inventory source is the [tagged YAML template](https://github.com/OISF/suricata/blob/suricata-8.0.5/suricata.yaml.in). The tables include active keys, commented examples, and named sequence entries from that template. Paths use dots, braces enumerate exact alternatives, and `[name]` denotes a named sequence element. A heading path is prepended to the paths in its table. Shown values for commented parameters are examples. Build substitutions are preserved conceptually. This inventory covers the shipped template. Private plugin options, other keys accepted only by source code, and arbitrary user-defined include contents are outside that source.

Capture scope excludes `af-packet`, `af-xdp`, `dpdk`, `pcap`, `pcap-file` input, `nfq`, `nflog`, `capture`, `netmap`, `pfring`, `ipfw`, `napatech`, `livedev.use-for-tracking`, per-interface affinity examples, the live receive-thread affinity set, and the capture-bypass option `stream.bypass`. It also excludes capture-specific `verdict-cpu-set`. Runmode and generic management/worker affinity stay in the inventory as engine topology. PCAP logging stays because it is an output, including its output-only BPF filter. EVE `pcap-file` stays because it is output metadata.

### Rule variables and rule inputs

| Parameter | Meaning | Group |
|---|---|---|
| `vars.address-groups.HOME_NET` | Addresses treated as the protected network in rule headers. | Rules |
| `vars.address-groups.EXTERNAL_NET` | External address set. Template uses the complement of `HOME_NET`. | Rules |
| `vars.address-groups.{HTTP_SERVERS,SMTP_SERVERS,SQL_SERVERS,DNS_SERVERS,TELNET_SERVERS}` | Separate address aliases for web, mail, SQL, DNS, and Telnet rule endpoints. | Rules |
| `vars.address-groups.{AIM_SERVERS,DC_SERVERS}` | Address aliases for AIM endpoints and domain controllers. | Rules |
| `vars.address-groups.{DNP3_SERVER,DNP3_CLIENT,MODBUS_CLIENT,MODBUS_SERVER,ENIP_CLIENT,ENIP_SERVER}` | Directional client/server aliases for industrial-protocol rules. | Rules |
| `vars.port-groups.{HTTP_PORTS,SHELLCODE_PORTS,ORACLE_PORTS,SSH_PORTS}` | Rule port sets for HTTP, shellcode rules (template excludes 80), Oracle, and SSH. | Rules |
| `vars.port-groups.{DNP3_PORTS,MODBUS_PORTS,FILE_DATA_PORTS,FTP_PORTS,SIP_PORTS}` | Rule port sets for DNP3, Modbus, file-bearing protocols, FTP, and SIP. | Rules |
| `vars.port-groups.{GENEVE_PORTS,VXLAN_PORTS,TEREDO_PORTS}` | UDP tunnel port aliases. Template also references each alias from the corresponding decoder. | Rules and tunnel decoders |
| `default-rule-path`, `rule-files` | Base directory and ordered list of signature sources to load. | Rules |
| `classification-file`, `reference-config-file`, `threshold-file` | Rule classification/priority mapping, reference URL definitions, and external threshold/suppression rules. | Rules |
| `reputation-categories-file`, `default-reputation-path`, `reputation-files` | Reputation category vocabulary, base path, and address-reputation data files. | Reputation |
| `legacy.uricontent` | Controls acceptance of the legacy URI-content keyword. | Detection parsing and matching |
| `action-order` | Precedence for matching rule actions, shown as pass, drop, reject, alert. | Detection action order |
| `packet-alert-max` | Size limit for alert collection on each packet. | Packet alert capacity |
| `pcre.match-limit`, `pcre.match-limit-recursion` | Regex match work and recursion/depth limits used by the PCRE rule implementation. | Detection parsing and matching |
| `asn1-max-frames` | Bounds the number of ASN.1 frames considered by rule decoding. | Detection parsing and matching |
| `geoip-database` | Filesystem path for GeoIP rule lookups. | GeoIP and file magic |
| `magic-file` | File-type detection database base name. Template can insert a build-specific value. | GeoIP and file magic |
| `engine-analysis.{rules-fast-pattern,rules}` | Generate fast-pattern and general rule-analysis reports in analysis mode. | Offline rule analysis |
| `firewall.enabled`, `firewall.rule-path`, `firewall.rule-files` | Experimental firewall mode switch, rule directory, and ordered firewall rule list. | Firewall |
| `include` | Additional YAML files inlined by the configuration loader. An input to group preparation. | Config inputs |

[Rule variables and template settings](https://github.com/OISF/suricata/blob/suricata-8.0.5/suricata.yaml.in#L15) · [Rule paths and includes](https://github.com/OISF/suricata/blob/suricata-8.0.5/suricata.yaml.in#L2322)

### Detection engine and profiling

| Parameter | Meaning | Group |
|---|---|---|
| `detect.profile` | Preset for signature-group capacity and memory tradeoffs. | Detection grouping |
| `detect.custom-values.{toclient-groups,toserver-groups}` | Directional group budgets when `profile` is `custom`. | Detection grouping |
| `detect.grouping.{tcp-priority-ports,udp-priority-ports}` | Prioritize exact TCP and UDP ports for individual signature groups within the grouping budget. | Detection grouping |
| `detect.sgh-mpm-context` | Select shared or per-group multi-pattern matcher contexts, or automatic choice. | Detection grouping |
| `detect.sgh-mpm-caching`, `detect.sgh-mpm-caching-path`, `detect.sgh-mpm-caching-max-age` | Enable cache, choose its directory, and set cache-entry age. | Detection grouping |
| `detect.prefilter.default` | Select the default signature prefilter strategy. | Detection grouping |
| `detect.inspection-recursion-limit` | Bounds recursive content inspection work. | Detection parsing and matching |
| `detect.stream-tx-log-limit` | Caps repeated transaction logging for signatures without application-layer keywords. | Detection parsing and matching |
| `detect.guess-applayer-tx` | Allow alert metadata to use the sole live transaction for rules without application-layer keywords. | Detection parsing and matching |
| `detect.delayed-detect` | Startup mode that starts packet handling before initial detection initialization. | Bootstrap |
| `detect.thresholds.{hash-size,memcap}` | Bucket count and memory budget for live detection threshold counters. | Threshold counters |
| `detect.profiling.inspect-logging-threshold` | Threshold for logging expensive inspection when the relevant profiling support is enabled. | Engine profiling |
| `detect.profiling.grouping.{dump-to-disk,include-rules,include-mpm-stats}` | Write group diagnostics and optionally include rule details and matcher stats. | Detection grouping |
| `mpm-algo`, `spm-algo` | Choose multi-pattern and single-pattern matching algorithms. | Detection parsing and matching |
| `profiling.sample-rate` | Sample one out of the configured number of packets for profiling. | Engine profiling |
| `profiling.rules.{enabled,filename,append,sort,limit,json}` | Rule profiler switch, output file, append behavior, report order, row cap and JSON toggle. | Engine profiling |
| `profiling.{keywords,prefilter,rulegroups,packets,locks,pcap-log}.{enabled,filename,append}` | Switch, filename, and append mode for each keyword, prefilter, rule-group, packet, lock or packet-output cost profiler. | Engine profiling |
| `profiling.packets.csv.{enabled,filename}` | Emit per-packet profiling CSV and choose its path. | Engine profiling |

[Detection and profiling sections](https://github.com/OISF/suricata/blob/suricata-8.0.5/suricata.yaml.in#L1782)

### Flow, stream, decoding, and allocation

| Parameter | Meaning | Group |
|---|---|---|
| `flow-timeouts.{default,tcp,udp,icmp}.{new,emergency-new}` | Idle timeout for a new flow, in normal and memory-emergency modes. | Flow timeouts |
| `flow-timeouts.{default,tcp,udp,icmp}.{established,emergency-established}` | Idle timeout for an established flow in each mode. | Flow timeouts |
| `flow-timeouts.{default,tcp}.{closed,emergency-closed}` | Idle timeout for closed flow state in each mode. Template exposes this pair for default and TCP only. | Flow timeouts |
| `flow-timeouts.{default,tcp,udp,icmp}.{bypassed,emergency-bypassed}` | Idle timeout for a flow in bypass state in each mode. This governs table retention. | Flow timeouts |
| `flow.{prealloc,emergency-recovery}` | Desired spare-flow count and percentage used by the manager to leave emergency mode. | Flow spare pool |
| `flow.{managers,recyclers}` | Number of flow manager and recycler threads. | Engine topology |
| `flow.hash-size` | Bucket count of the live flow table. | Tracking tables |
| `flow.rate-tracking.{bytes,interval}` | Byte threshold and measurement window in seconds for flow-rate accounting. | Flow rate accounting |
| `defrag.timeout`, `defrag.host-config.[name].{timeout,address}` | Default fragment tracker timeout and per-destination IPv4/IPv6 overrides. `dmz` and `lan` are examples. | Defrag timeouts |
| `defrag.{hash-size,trackers,max-frags,prealloc}` | Defrag table bucket count, tracker count, retained fragment limit, and preallocation switch. | Tracking tables |
| `host.{hash-size,prealloc}`, `ippair.{hash-size,prealloc}` | Bucket count and initial object reserve for the respective state table. | Tracking tables |
| `flow.memcap`, `defrag.memcap`, `host.memcap`, `ippair.memcap` | Memory budget for each corresponding subsystem. | Memory cap by owner |
| `stream.memcap`, `stream.reassembly.memcap` | TCP session tracking and reassembly memory budgets. | Memory cap by owner |
| `stream.{memcap-policy,midstream-policy}`, `stream.reassembly.memcap-policy`, `flow.memcap-policy`, `defrag.memcap-policy`, `app-layer.error-policy` | Action when a resource cap is hit, on midstream pickup, or after an application parser error, as applicable. | Exception policy |
| `exception-policy` | Default on error across subsystems. `auto` depends on IDS or IPS mode. | Exception policy |
| `stream.{checksum-validation,midstream,async-oneside,inline,drop-invalid,liberal-timestamps}` | Control TCP checksum checking, pickup of already-open sessions, one-sided tracking, inline behavior, invalid packet disposition, and timestamp tolerance. | TCP session policy |
| `stream.{max-syn-queued,max-synack-queued}` | Bound queued alternatives for each handshake packet type. | TCP session policy |
| `stream.prealloc-sessions`, `stream.reassembly.segment-prealloc` | Initial per-thread session and segment reserves. | Tracking tables |
| `stream.reassembly.{depth,toserver-chunk-size,toclient-chunk-size,randomize-chunk-size,randomize-chunk-range}` | Inspection depth, directional delivery sizes, and their randomization settings. | TCP reassembly |
| `stream.reassembly.{raw,check-overlap-different-data,max-regions}` | Raw stream inspection, conflicting-overlap checking, and streaming-buffer region limit. | TCP reassembly |
| `stream.reassembly.urgent.{policy,oob-limit-policy}` | Handling of TCP urgent data and the action after the out-of-band limit is exceeded. | TCP reassembly |
| `host-os-policy.{windows,bsd,bsd-right,old-linux,linux,old-solaris,solaris,hpux10,hpux11,irix,macos,vista,windows2k3}` | Assign OS-specific TCP/defrag behavior by destination CIDR. | Host OS policy |
| `decoder.{teredo,vxlan,geneve}.{enabled,ports}` | Enable UDP tunnel decapsulation and choose candidate ports. | Tunnel decoders |
| `decoder.max-layers` | Bound nesting depth during packet decoding. | Decoder limits |
| `vlan.use-for-tracking`, `decoder.recursion-level.use-for-tracking` | Include VLAN identity and tunnel recursion level in flow/defrag tracking keys as applicable. | Tracking identity |

Template flow-timeout values in seconds, in order `new / established / closed / bypassed`.

| Protocol | Normal | Emergency |
|---|---|---|
| default | 30 / 300 / 0 / 100 | 10 / 100 / 0 / 50 |
| TCP | 60 / 600 / 60 / 100 | 5 / 100 / 10 / 50 |
| UDP | 30 / 300 / — / 100 | 10 / 100 / — / 50 |
| ICMP | 30 / 300 / — / 100 | 10 / 100 / — / 50 |

[Flow, stream, and decoder sections](https://github.com/OISF/suricata/blob/suricata-8.0.5/suricata.yaml.in#L1489)


### Application layer

Paths in this table are under `app-layer.protocols` except `app-layer.error-policy`, covered under exception policy.

| Parameter | Meaning | Group |
|---|---|---|
| `{telnet,rfb,mqtt,krb5,bittorrent-dht,snmp,ike,tls,pgsql,dcerpc,ftp,websocket,rdp,ssh,doh2,http2,smtp,imap,pop3,smb,nfs,tftp,http,modbus,dnp3,enip,ntp,quic,dhcp,sip,mdns}.enabled` | Enable the named protocol's parser/detection support. Some protocols support detection-only. | Protocol registration |
| `{dns,ldap}.{tcp,udp}.enabled` | Protocol support switched independently by transport. | Protocol registration |
| `{rfb,tls,pop3,smb,modbus,dnp3,enip}.detection-ports.dp`, `enip.detection-ports.sp` | Destination or source ports for protocol probes. | Protocol registration |
| `{dns,ldap}.{tcp,udp}.detection-ports.dp` | Transport-specific destination probe ports for DNS and LDAP. | Protocol registration |
| `mqtt.{max-msg-length,subscribe-topic-match-limit,unsubscribe-topic-match-limit,max-tx}` | Limits for message length, matching subscribe/unsubscribe topic lists, and outstanding transactions. | Parser options |
| `tls.{ja3-fingerprints,ja4-fingerprints,encryption-handling}`, `ssh.{hassh,encryption-handling}` | Fingerprint collection and handling modes after encryption starts. | Parser options |
| `{pgsql,pop3,smb,modbus}.stream-depth` | Per-protocol TCP inspection/reassembly depth override. | Parser options and TCP reassembly |
| `{pgsql,dcerpc,ftp,smtp,pop3,smb,nfs,dnp3,ldap}.max-tx` | Bound in-flight transaction state in each respective parser. | Parser options |
| `dcerpc.max-stub-size`, `smb.dcerpc.max-stub-size` | Bound DCERPC stub reassembly, including the SMB-carried case. | Parser options |
| `ftp.memcap` | FTP tracking memory budget. | Memory cap by owner |
| `websocket.max-payload-size` | Limits payload bytes processed by the WebSocket parser. | Parser options |
| `http2.{max-streams,max-table-size,max-reassembly-size,max-frames,compression-bomb-limit}` | HTTP/2 limits for concurrent streams, dynamic header table, reassembly, frames and decompression expansion. | Parser options |
| `smtp.raw-extraction` | Extract raw SMTP data rather than MIME-decoded content. | Parser options |
| `smtp.mime.{decode-mime,decode-base64,decode-quoted-printable,header-value-depth,extract-urls,extract-urls-schemes,log-url-scheme,body-md5}` | Select MIME and transfer decoding, header length limit, URL extraction and schemes, whether to log the scheme, and body digest generation. | Parser options |
| `smtp.inspected-tracker.{content-limit,content-inspect-min-size,content-inspect-window}` | Limit inspected content and set minimum delivery size plus sliding inspection window. | Parser options |
| `http.memcap`, `http.byterange.memcap` | HTTP parser and HTTP byterange tracking memory caps. | Memory cap by owner |
| `http.byterange.timeout` | Idle expiration of an HTTP byterange assembly. | Parser options |
| `http.libhtp.default-config.personality` | HTTP behavior and normalization profile for unmatched server addresses. | HTTP parser policy |
| `http.libhtp.default-config.{request-body-limit,response-body-limit,request-body-minimal-inspect-size,response-body-minimal-inspect-size,request-body-inspect-window,response-body-inspect-window}` | Per-direction body inspection cap, minimum initial inspection size and window. | HTTP parser policy |
| `http.libhtp.default-config.{response-body-decompress-layer-limit,http-body-inline,compress-depth,decompress-depth}` | Layer cap for response decompression, incremental inspection mode, and compressed/decompressed byte limits. | HTTP parser policy |
| `http.libhtp.default-config.swf-decompression.{enabled,type,compress-depth,decompress-depth}` | Switch, compression formats, and input/output limits for SWF decompression. | HTTP parser policy |
| `http.libhtp.default-config.{randomize-inspection-sizes,randomize-inspection-range,double-decode-path,double-decode-query}` | Randomization controls for inspection sizes and optional second URI decoding passes. | HTTP parser policy |
| `http.libhtp.default-config.{lzma-enabled,lzma-memlimit,compression-bomb-limit,decompression-time-limit,max-tx,headers-limit}` | LZMA switch and memory limit, expansion and time bounds, transaction and header limits. | HTTP parser policy |
| `http.libhtp.server-config.[name].{address,personality,request-body-limit,response-body-limit,double-decode-path,double-decode-query}` | Named CIDR overrides for HTTP behavior and body/URI policy. `apache` and `iis7` are examples. | HTTP parser policy |
| `modbus.request-flood` | Outstanding-request threshold used to detect flooding. | Parser options |
| `dnp3.{max-points,max-objects}` | Bounds parsed points and objects. | Parser options |
| `ldap.max-responses` | Bounds responses kept or processed for a transaction. | Parser options |

[Application-layer section](https://github.com/OISF/suricata/blob/suricata-8.0.5/suricata.yaml.in#L926)

### Outputs

Paths are under `outputs`. Each top-level output name selects a logger. Paths below `eve-log.types` select an EVE event logger.

| Parameter | Meaning | Group |
|---|---|---|
| `{fast,alert-debug}.{enabled,filename,append,filetype}` | Switch, sink name, append behavior, and sink transport for compact or debug alert logging. | Output topology |
| `eve-log.{enabled,filetype,filename,threaded,buffer-size}` | EVE instance, transport and destination, per-thread files, and output buffer size. | Output topology |
| `eve-log.{prefix,identity,facility,level}` | Record prefix and syslog identity, facility and severity. | EVE formatting or output topology where sink-owned |
| `eve-log.{ethernet,metadata,suricata-version,pcap-file,community-id,community-id-seed}` | Include Ethernet headers, metadata, engine version, offline filename, and flow correlation identifier plus its seed. | EVE formatting |
| `eve-log.redis.{server,port,async,mode,key,stream-maxlen,stream-trim-exact}` | Redis endpoint, reply mode, operation, key and stream retention controls. | Output topology |
| `eve-log.redis.pipelining.{enabled,batch-size}` | Enable Redis command batching and set its batch size. | Output topology |
| `{eve-log,file-store}.xff.{enabled,mode,deployment,header}` | Read a configured forwarded-address header, choose overwrite/extra field, and interpret proxy placement. | EVE formatting / file output policy |
| `eve-log.types.alert.{payload,payload-buffer-size,payload-printable,payload-length,packet,http-body,http-body-printable,websocket-payload,websocket-payload-printable,tagged-packets,verdict}` | Include selected Base64, printable, length or full-packet fields, tagged packets, and final packet disposition. Buffer size constrains serialized payload. | EVE formatting |
| `eve-log.types.alert.metadata`, `eve-log.types.alert.metadata.{app-layer,flow}`, `eve-log.types.alert.metadata.rule.{metadata,raw,reference}` | Enable alert metadata, then select app-layer and flow context and the rule metadata, rule text or references. | EVE formatting |
| `eve-log.types.frame.{enabled,payload-buffer-size}` | Enable application-layer frame events and constrain their payload buffer. | EVE event selection / formatting |
| `eve-log.types.anomaly.{enabled,packethdr}`, `eve-log.types.anomaly.types.{decode,stream,applayer}` | Enable anomaly records, choose source classes, and include packet headers. | EVE event selection / formatting |
| `eve-log.types.http.{extended,custom,dump-all-headers}` | Select extra HTTP fields, named headers, or whole direction-specific header sets. | EVE formatting |
| `eve-log.types.dns.{version,enabled,requests,responses,formats,types}` | DNS schema version, logger switch, directions, answer layout and RR-type filter. | EVE event selection / formatting |
| `eve-log.types.tls.{extended,session-resumption,custom}` | Select detailed or custom TLS fields and resumed-session logging behavior. | EVE formatting |
| `eve-log.types.files.{force-magic,force-hash}` | Force file type or digest calculation for logged files. | File output policy |
| `eve-log.types.drop.{alerts,flows,verdict}` | Include causal alerts, choose logging frequency per flow direction, and include verdict. | EVE event selection / formatting |
| `eve-log.types.smtp.{extended,custom,md5}` | Select extended or named SMTP fields and which field hashes to include. Body digest needs parser support. | EVE formatting / parser options |
| `eve-log.types.smb.types` | Restrict SMB records by transaction type. | EVE formatting |
| `eve-log.types.{ntp,arp,dhcp,pgsql}.enabled`, `eve-log.types.dhcp.extended` | Toggle named loggers and select full DHCP detail versus basic address mapping. | EVE event selection / formatting |
| `eve-log.types.{mqtt,pgsql}.passwords`, `eve-log.types.mqtt.string-log-limit` | Control credential fields and bound logged MQTT strings. | EVE formatting |
| `eve-log.types.stats.{totals,threads,deltas,null-values}` | Choose merged, per-thread, delta, or zero-valued counters in EVE. | Stats output |
| `eve-log.types.stream.{all,event-set,state-update,spurious-retransmission}` | Select TCP diagnostic records by packet, event, state change or retransmission. | EVE event selection / formatting |
| `eve-log.types` entries `{mdns,dnp3,websocket,enip,ftp,rdp,nfs,tftp,ike,dcerpc,krb5,bittorrent-dht,snmp,rfb,sip,quic,ldap,pop3,ssh,http2,doh2,flow,netflow,metadata}` | Select named event loggers. Flow and netflow summarize bidirectional and unidirectional flows. Metadata emits saved rule variables and state. | EVE event selection |
| `tls-store.{enabled,certs-log-dir}` | Enable certificate-chain storage and choose its directory. | Output topology |
| `pcap-log.{enabled,filename,limit,max-files,compression,lz4-checksum,lz4-level,mode,dir,ts-format}` | Enable packet-file output and choose names, rotation, retention, compression, per-thread mode, location and timestamp suffix. | Output topology |
| `pcap-log.{use-stream-depth,honor-pass-rules,conditional,bpf-filter}` | Limit recorded packets by inspection depth, pass rules, alert/tag selection, or output-only BPF. | Packet output policy |
| `stats.{enabled,filename,append,totals,threads,null-values}` | Enable text stats output, select sink and append behavior, and choose aggregated, thread and zero counters. | Stats output |
| `file-store.{version,enabled,dir,write-fileinfo,force-filestore,stream-depth,max-open-files,force-hash}` | File-store format, switch and path, sidecar output, force-store policy, extraction depth, open-file budget and digests. | File output policy and output topology |
| `{tcp-data,http-body-data}.{enabled,type,filename}` | Emit reconstructed TCP data or HTTP bodies to the selected destination. | Output topology |
| `lua.{enabled,path,cpath,scripts-dir,scripts}` | Enable Lua loggers and configure module search paths, script directory and scripts. | Output topology |

[Outputs](https://github.com/OISF/suricata/blob/suricata-8.0.5/suricata.yaml.in#L89)

### Process, logging, metrics, datasets, and threading

| Parameter | Meaning | Group |
|---|---|---|
| `suricata-version` | Template configuration-version marker. | Bootstrap |
| `plugins` | Shared-object or other plugin paths to load during initialization. | Bootstrap |
| `default-log-dir`, `sensor-name` | Base directory of output sinks and sensor identity used by logging modules. | Output topology |
| `stats.{enabled,decoder-events,decoder-events-prefix,stream-events}` | Enable stats and select event families and decoder counter prefix. | Stats registration |
| `stats.exception-policy.per-app-proto-errors` | Enable exception counters split by application protocol. | Stats registration |
| `stats.interval` | Seconds between periodic stats samples. | Stats cadence |
| `heartbeat.output-flush-interval` | Periodic output flush cadence. Zero disables it. | Output flush cadence |
| `logging.{default-log-level,default-log-format,default-output-filter,stacktrace-on-signal}` | Global diagnostic severity, message layout, message filter and diagnostic stack-trace behavior. | Diagnostic logging |
| `logging.outputs.console.{enabled,type}` | Diagnostic console switch and format. | Diagnostic logging |
| `logging.outputs.file.{enabled,level,filename,format,type}` | Diagnostic file switch, threshold, destination, layout and format. | Diagnostic logging |
| `logging.outputs.syslog.{enabled,facility,format,type}` | Diagnostic syslog switch, facility, layout and format. | Diagnostic logging |
| `datasets.defaults.{memcap,hashsize}` | Default per-set memory and hash size when a definition omits them. | Datasets |
| `datasets.limits.{single-hashsize,total-hashsizes}` | Per-dataset and aggregate rule-dataset hash-size budgets. | Datasets |
| `datasets.rules.{allow-absolute-filenames,allow-write}` | Allow rule-provided absolute/parent paths and persistent writes. | Datasets |
| `run-as.{user,group}`, `security.limit-noproc` | Process identity and whether to prevent process creation. | Bootstrap |
| `security.landlock.enabled`, `security.landlock.directories.{read,write}` | Linux Landlock restriction and allowed roots. | Bootstrap |
| `security.lua.allow-rules` | Allow Lua in detection rules. | Bootstrap |
| `pid-file`, `daemon-directory`, `umask`, `coredump.max-dump` | PID path, daemon working directory, file-creation mask, and max core size. | Bootstrap |
| `host-mode` | Operating posture for reject actions, selected automatically by IDS/IPS mode when configured as auto. | Bootstrap |
| `unix-command.{enabled,filename}` | Enable the control socket and choose its path. | Bootstrap |
| `max-pending-packets`, `default-packet-size` | Packet object reserve and initial packet buffer size. | Engine topology |
| `runmode`, `autofp-scheduler` | Processing topology and how autofp distributes flows among workers. | Engine topology |
| `threading.{set-cpu-affinity,autopin,detect-thread-ratio,stack-size}` | Enable affinity, automatic CPU placement, detection worker ratio and thread stack size. | Engine topology |
| `threading.cpu-affinity.{management-cpu-set,worker-cpu-set}.cpu` | CPU list per thread class. | Engine topology |
| `threading.cpu-affinity.worker-cpu-set.{mode,threads}`, `threading.cpu-affinity.worker-cpu-set.prio.{low,medium,high,default}` | Worker affinity mode/count, CPU masks by priority and fallback priority. | Engine topology |

[Stats and plugin settings](https://github.com/OISF/suricata/blob/suricata-8.0.5/suricata.yaml.in#L62) · [Bootstrap and datasets](https://github.com/OISF/suricata/blob/suricata-8.0.5/suricata.yaml.in#L1285) · [Thread settings](https://github.com/OISF/suricata/blob/suricata-8.0.5/suricata.yaml.in#L1891)


## 2. Reload groups and feasibility

A group applies to the subsystem already running in the process. The live-state column also covers objects already in that subsystem. A prospective-only implementation is insufficient for the requested reload contract. When a setting cannot be applied safely to existing objects, the table states the limitation or puts the setting behind a restart.

**Scope** estimates hand-edited production files for the eventual group after shared command plumbing. They are planning ranges, excluding docs and tests. **Maintenance** estimates upstream merge burden based on hot-path and ownership changes. Rows marked restart describe what a live implementation would entail, with no live patch proposed at present. The two test estimates distinguish implementation-level unit tests from Suricata-Verify behavioral coverage. True in-process transitions require a live or Unix-socket harness wherever the fixture runner starts a fresh process for each stage.

| Group | Proposed application to the running engine and existing state | Synchronization, risk, and overlap | Scope and maintenance | Unit / Suricata-Verify coverage |
|---|---|---|---|---|
| **Rules** | Use the existing rule-reload entry points for rules, variables, classifications, references, and external thresholds. A stricter grouped API would need explicit candidate-failure handling and well-defined treatment of state associated with changed signatures. | Existing generation swap and worker acknowledgement. Rule reload can have dataset and reputation side effects. Serialize with detection grouping, related matching settings, firewall rules and tenant operations. | Stock available. Strict group isolation and rollback are medium to high, about 4–9 files, medium maintenance. | Medium / medium. Invalid rules, expected SID transitions, and active traffic. Check removal and follow-up reload after failure. |
| **Detection grouping** | Build complete signature groups and worker detection contexts from staged grouping settings and the currently effective rule inputs. Apply to detection on the next packet or transaction processed after worker cutover. TCP and UDP priorities, profile and directional budgets move together. | Reuse worker swap and idle-worker wakeups. Current 8.0.5 grouping reads startup-root values even during a rule rebuild. Need explicit inputs into candidate build. Peak RAM includes old and new detection engines. Coordinate with rules and tenant reload, and keep diagnostic files/caches from reporting an aborted generation. | Medium, about 3–7 files, medium maintenance. Runtime cost scales with ruleset size. | Medium / medium. Tight custom budgets with competing TCP and UDP ports. Inspect actual grouping, plus unchanged expected alerts. |
| **Detection parsing and matching** | Apply candidate options to a rebuilt engine. Move global PCRE, matcher and ASN.1 configuration to explicit build or runtime context as appropriate. Rebuild existing signatures when parsing or matcher inputs change. | Worker swap suffices only after eliminating mutable legacy globals; built signatures can depend on previous parsers and algorithms. Combine with rule/detection coordinator. Keep algorithm changes restart-first while ownership is split. | High, about 6–14 files spanning C and Rust, high maintenance. | Medium / high. Regex limits, ASN.1 fixtures, matcher equivalence across algorithms, invalid build and parity after reload. |
| **Detection action order** | Change precedence for future verdicts on the running workers by ordering the candidate engine's rules with its own immutable action order. Existing pass/drop/bypass flow decisions may be sticky and require explicit safe invalidation or a restart for strict retroactive semantics. | Today order is shared mutable state. Avoid in-place edits. Coordinate with firewall/rules and verify flow flags before claiming existing-state coverage. Wrong precedence can change IPS verdicts. | High, about 4–9 files, medium to high maintenance. | Medium / high. Overlapping pass/drop/reject/alert rules, an existing flow with cached decisions, and correct verdict during cutover. |
| **Packet alert capacity** | Restart initially. Packet alert storage and per-worker detection work arrays depend on the limit. | Live change would need a drain or versioned allocation sizes across producers, consumers and outputs. Out-of-bounds and truncation risks. | Live: high, about 6–12 files, high maintenance. | Medium / high. Boundary sizes, recycled packets of both capacities, rules and EVE logging under load. |
| **Threshold counters** | Consider `detect.thresholds.memcap` as an independent scalar. Restart for live hash resizing unless a migration preserves threshold counters. | Budget field already atomic in THash; add a validating owner adapter. Rehash needs coordination across workers and expiry management. Distinguish shared counters from `threshold-file`. | Cap low, about 2–4 files, low maintenance. Live resize high, about 5–9 files, high maintenance. | Low for cap and high for resize / medium to high. Check limiting and preservation of pre-existing throttled state. |
| **Flow timeouts** | Publish default/TCP/UDP/ICMP normal, emergency, and derived values as one generation. Existing flows are reevaluated in a paced sweep using last activity and current state. Preserve the active emergency mode. Current startup normalizes an emergency timeout above its normal counterpart. TODO decide whether to match that normalization or reject it during live validation. | Workers and managers read policy. Invalidate or version both per-flow policy and bucket deadlines, signal all managers under the existing wait protocol, and reconcile without scanning under a socket/coordinator lock. A large decrease can expire many flows and create output or recycler pressure. Coordinate with flow cap, spare-pool changes and publish order. | Medium to high, about 5–9 files, medium to high maintenance due to hot paths. | Medium / high. Shorter and longer values, multiple managers, stale cached deadlines, emergency transitions, already idle flows, malformed config and observed flow retirement. |
| **Flow spare pool** | Change the live spare target and emergency-recovery percentage together. Existing flow manager already adjusts the spare queue. Existing active flows stay tracked except normal or emergency reclamation. | Manager-owned coherent values, existing spare queue locks, bounded grow/shrink and cap checks. Coordinate with cap and timeout writes. Define completion as accepted target, with convergence separately visible. | Medium, about 3–5 files, medium maintenance. | Medium / medium. Grow and shrink under cap, pressure and recovery, failed validation preserves policy. |
| **Flow rate accounting** | Restart initially. Interval sizes per-flow counter rings and enabling uses registered flow storage. | Live migration needs storage reserved in advance, time-bucket conversion or explicit reset under flow ownership, and synchronization with flow expiry. Existing ring state cannot simply be reinterpreted. | Live: high, about 4–8 files, high maintenance. | Medium / high. Window changes, existing bucket continuity, bidirectional counters, memory overhead. |
| **Memory cap by owner** | Use stock `memcap-set` for explicit values. Proposed YAML path updates one live owner cap per request, including flow, defrag, host, IP pair, stream, stream reassembly, HTTP, HTTP byterange and FTP. Existing allocations are preserved. | Reuse owner atomics and current-use validation. Lowering a cap does not evict objects. An allocation can race validation. Audit setter guarantees and coordinate direct socket setters with grouped YAML updates. A cross-owner all-or-nothing transaction would need allocator cooperation. | Low, about 2–5 files plus owner-specific fixes, low maintenance. | Low / low to medium. Accepted value, refusal below use, absent/default value, direct setter overlap and live allocation behavior. |
| **Defrag timeouts** | Stage default and destination IPv4/IPv6 overrides together. To reach already tracked datagrams, recompute or explicitly rebase their timers under tracker ownership. Current code pins a scalar per tracker. | Swap radix map with bounded reader lifetime. Existing trackers need a walk or generation-aware lookup and expiry scheduling. Never extend expired state that was already retired. Coordinate with OS policy, exhaustion and fragment cleanup. | High for existing trackers, about 4–8 files, medium maintenance. Prospective-only map swap is smaller. | Medium / high. IPv4/IPv6 CIDR precedence, removal, already-open datagram, near-expiry completion and pressure. |
| **Tracking tables** | Restart for flow/host/IP pair/defrag hash sizes, defrag pools, host/IP pair preallocation, and TCP session and segment reserves. | Existing objects sit in active hashes, pools and queues. Hash migration needs row locking and identity continuity. Pool replacement needs draining and per-thread coordination. Resizing all at once raises peak memory and risks losing state. | Live: high to very high, about 8–18 files, high maintenance. | High / high. Rehash, state continuity, partial allocation failure, concurrent expiration and shutdown. |
| **Tracking identity** | Restart for VLAN or recursion tracking key changes. Existing entries encode the old identity. | Requires re-keying flows and defrag state, preserving flow/thread ownership and defining collisions or splits. Some historic traffic distinctions cannot be recovered. | Live: very high, about 7–14 files, high maintenance. | High / high. Same tuples across VLANs and tunnels, in-flight directionality, merges, splits and stateful rules. |
| **TCP session policy** | Classify options individually. Forward-looking checks can publish worker-local or immutable runtime values. Established sessions cannot recover missed handshake packets or undo prior decisions. Keep inline/midstream/semantic transitions restart-first until per-field migration is proved. | Workers directly access shared stream globals, and existing sessions hold state derived from them. Requires packet safe-point publication and compatible handling of already-open sessions. Coordinate with parser, reassembly and exception policy. | High, about 5–10 files, high maintenance. | Medium / high. Keep a connection open, drive handshake and state edges, assert IDS/IPS verdict and regression under traffic. |
| **TCP reassembly** | Explicitly define active-session behavior per field. Reassembly depth is copied into TCP sessions, and already discarded bytes cannot be reconstructed. Changes to gaps, overlap, urgent-data semantics or buffers may need ordered drain or a restart. | Session-owner migrations, app-layer consumer consistency and reassembly buffer lifetime. Simple global swap is insufficient. Coordinate with parser policy, file-store depth and stream outputs. | High to very high, about 6–12 files, high maintenance. | High / high. Existing streams before/after, gaps, both directions, conflicting overlap, depth boundaries and duplicate/missing app-layer records. |
| **Host OS policy** | Stage one CIDR map for TCP and defrag. An existing TCP direction or defrag tracker can already have a fixed policy. Reinterpreting earlier overlaps is unsafe. Restart for a strict existing-session change until supported migration is defined. | Scalar lookups can use a short reader lock or generation reference. Keep both TCP directions coherent. Coordinate with TCP session policy and defrag. | Medium for map replacement, high for strict existing-state transition, about 4–8 files, medium to high maintenance. | Medium / high. IPv4/IPv6 precedence, old and new TCP directions and fragments, consistency during overlap handling. |
| **Tunnel decoders** | A staged set of enable switches and port lists can affect subsequent packet decoding in running workers. Adding a port does not recreate missed traffic. Removing it can strand existing tunnel-derived flows until expiry. | Publish one read-only port snapshot; defer old list reclamation until all packet readers leave it. Decide joint updates when a rule and decoder share a YAML alias. Coordinate with tracking identity. | Medium, about 4–7 files, medium maintenance. | Medium / medium. Enable/disable and exact ports per decoder, existing inner flows, malformed ports. |
| **Decoder limits** | Apply a validated nesting limit to subsequent packets on running workers. Packets already decoded keep their result. | Potential atomic scalar or worker snapshot. Verify C/Rust decoder readers and counter behavior. Related to tunnel decoders, independent of flow keys if only the depth limit changes. | Low to medium, about 2–5 files, low maintenance. | Low / medium. Packet chains just below and above the limit, invalid value and unchanged ordinary traffic. |
| **Protocol registration** | Restart initially for parser enablement, detection-only, and transport-specific probe-port changes. | Parser registration builds shared detection tables and worker matcher state. Existing app-layer state, rule keywords and logger bits depend on the old registries. A true live change needs a coordinated parser/detect/output cutover and state-transition rules. | Very high, about 10–20+ files across C/Rust, high maintenance. | High / high. Long-lived TCP/UDP and protocol changes, output/rule compatibility, idle workers and failed registry build. |
| **Parser options** | Review by protocol. Some max-transaction and size limits can govern subsequent work on an existing parser state. Already discarded bytes, stored fields, evicted transactions and previous encryption/bypass decisions cannot be recovered. | Per-parser state owner publishes policy at a safe boundary, audits Rust/C globals, and handles state already beyond new limits. Coordinate with stream and logger settings that require retained data. | Medium for one proven scalar, high/very high for whole family, about 2–6 files per protocol, high cumulative maintenance. | Medium / high per protocol. Existing and new sessions, boundary limits, media-specific encoding and EVE parity. |
| **HTTP parser policy** | Build and validate a fresh libhtp configuration and CIDR map. Existing HTTP state keeps a pointer into its own config and parser handle. Restart for changes that must affect existing connections unless libhtp can safely reconfigure specific fields in flight. | Pin generation until parser objects retire. A next-connection-only snapshot is feasible and explicitly falls short of live existing-state semantics. Coordinate with TCP depth, HTTP outputs and parser memory controls. | Medium to high for generations, very high for strict migration, about 4–10 files, high maintenance. | Medium / high. Active HTTP across reload, CIDR map removal, failed parse, old config reclamation and body limit continuity. |
| **Exception policy** | Publish the effective defaults and per-subsystem overrides together. Existing flows use the new policy on subsequent exceptions. Prior drops or bypasses cannot be undone. | One immutable policy, canonical IDS/IPS resolution, counter IDs prepared across possible policies, no direct root-node mutation. Coordinate with memcaps, parser, TCP and stats. Incorrect defaults change IPS traffic disposition. | High, about 7–14 files, high maintenance. | Medium / high. Policy matrix, invalid policy, mixed overrides, active flows and exact drop/pass/counter transitions. |
| **Reputation** | Stock can reread data contents at startup-configured paths during a rules reload. Dedicated reload needs staged data/path updates and safe handling of pre-existing per-host values. Category schema starts with restart. | Coordinate with rule compilation and the versioned radix/per-host registry. Avoid candidate writes visible to live host lookups prior to commit. | High, about 4–8 files, high maintenance. | Medium / high. Positive/negative matches, deleted address data, host already tracked, parse failure, category compatibility. |
| **Datasets** | Stock reload refreshes eligible static rule-owned sets. YAML defaults/limits and permissions need dedicated handling. Existing mutable sets must retain entries or expose explicit, separately agreed migration. | Registry lock and lifetimes across engine generations. Existing hiding/cleanup starts before candidate success in the stock path. Files and write policies bring ownership and persistence concerns. Serialize with rule reload and dataset commands as needed. | High, about 5–10 files, high maintenance. | High / high. Static refresh, retained dynamic entries, limits, rollback, persistence and concurrent adds/removes. |
| **GeoIP and file magic** | Separate owner adapters are plausible for staged handle replacements. Existing detection or file transactions can already hold contexts or cached results. Restart until lifetime and rules coupling are traced. | Candidate-open validation and per-thread safe reclamation. Coordinate GeoIP with rule rebuild and magic with file loggers/storage. TODO verify handle ownership in builds with and without each dependency. | Medium to high, about 3–7 files per owner, medium maintenance. | Medium / medium to high. New valid file/DB, invalid path, active file transaction, GeoIP matches before/after. |
| **Firewall** | Restart for mode and initially for YAML path/list edits. Same-path file contents can use the existing rule mechanism in firewall mode, with failure behavior reviewed first. | Firewall errors can terminate 8.0.5 loading. A strict reload must propagate errors without terminating, stage rules and coordinate with action order/rules. Existing sticky decisions need inspection. | High, about 5–10 files, high maintenance. | Medium / high. Valid and invalid files, live netns verdicts, order, and availability across failure. |
| **EVE formatting** | Scope to fields that only affect future records. Existing transactions use new formatting when emitted after cutover, subject to data available from parser or file state. Old records remain on disk. | Immutable options read by active logger threads, with sink-side fields delegated to topology. Validate disclosure changes such as passwords and payloads explicitly. Coordinate with parser capture of fields and EVE types. | Medium per logger slice, about 3–7 files, medium maintenance. | Medium / medium. Same long-lived flow emits under both generations, no duplicated events, correct redaction and fields. |
| **EVE event selection** | Toggle only proven logger categories initially. Full events switching needs compatibility with in-flight transaction logged bits and parser masks. Historical unlogged transactions cannot be reconstructed. | Stable registered logger identity for simple gates, or synchronized worker/transaction contexts for topology changes. Coordinate with parser registration and output generation. | Medium to high, about 5–10 files, medium to high maintenance. | Medium / high. Active transaction on cutover, disable/reenable, once-only logging and expected skipped events. |
| **File output policy** | Apply safe flags on future file work in the existing module, with a plan for partially handled files. Previous bytes and missing digests cannot be recovered. Paths and file-store switch follow output topology. | File delivery and extraction need ordered cutover with TCP/app-layer state. Force-store and digest changes must account for file buffers, tracker state and sink retention. | High, about 4–9 files, high maintenance. | Medium / high. In-progress extraction, sidecar consistency, forced digest/store and open-file limits. |
| **Packet output policy** | Replace output-only selectors for future PCAP records, where options do not depend on flow flags already set. Preserve historical records. | Stage any compiled filter, swap it with a reader lifetime guarantee, and audit queued packets and pass-rule state. Coordinate with PCAP sink rotation/close and TCP depth. | Medium to high, about 3–7 files, medium maintenance. | Medium / medium. Filter old/new packet set, pass and tag selections, packet ordering and rolling files. |
| **Output topology** | Restart initially for arbitrary logger/sink/Lua/Redis configuration. Full live replacement must prepare sinks, build contexts for existing owner threads and drain the old generation. `reopen-log-files` only reopens existing destinations. | Packet, flow, stats, file, transaction and stream loggers have distinct lifetimes. Worker/manager acknowledgements, setup rollback, buffering, filename collisions and rotation sequencing matter. Reopen, flush, and shutdown must share sink lifetime protection. | Very high, about 12–25+ files, high maintenance. | High / high. Idle and busy threads, bad sinks, open file counts, duplicate/lost records, Redis/Unix sink disconnect, rotate plus reload. |
| **Diagnostic logging** | Change severity in running emitters with stable sinks after auditing effective C/Rust filtering. Full sink/filter swaps require managed writer lifetime. Signal stacktrace setup stays with bootstrap until audited. | Per-sink severity and startup/env overrides matter. Current reinit tears down global state first. Full swap needs prepare/commit with reader lifetime, including logging during reload errors. | Level medium, full high, about 3–9 files, medium to high maintenance. | Medium / medium. Filter and level precedence, failed sink setup, concurrent emits, and old sink drained without lost error diagnostics. |
| **Stats cadence** | Update the periodic sampler deadline and interval in the running stats thread. Existing counters continue accumulating. | Signal the stats management condition and recompute its wait. Preserve unrelated counter synchronization cadence. Coordinate with output flush only if they share deadlines or sink, which must be checked. | Low, about 2–4 files, low maintenance. | Low / medium. Shorter/longer intervals, no duplicate sample, shutdown while waiting. Prefer a controllable clock for units. |
| **Stats registration** | Restart initially for global stats enablement, decoder event naming and per-protocol counter registration. | Changes counter IDs, worker-local arrays, management threads and output schema. A runtime design could pre-register a stable superset and gate collection. | Live: high, about 5–10 files, medium to high maintenance. | Medium / high. Counter IDs, namespaces, enabled/disabled states and old worker contexts. |
| **Stats output** | Update safe presentation fields for the next snapshot. Changing text sink or enabling its logger follows output topology. | Stats writer needs stable option snapshot. Delta behavior requires establishing a baseline on transition. Coordinate with EVE and counters. | Low to medium for formatting, about 2–5 files, low to medium maintenance. | Low / medium. Existing counter values, deltas and zero handling across a reload. |
| **Output flush cadence** | Adjust an active flusher's deadline. Zero-to-positive needs a dormant or newly managed thread and registration of current sinks. | Wake flusher and use existing file-list locking. Coordinate with output topology, rotation and shutdown. Avoid flushing freed file contexts. | Low for an existing flusher, medium for on/off, about 3–6 files, medium maintenance. | Medium / medium. Buffered record flush, disabled→enabled, thread cleanup and simultaneous rotation. |
| **Engine profiling** | Keep configuration restart-first except stock compiled rule-profiler start/stop controls. Targets and data structures can be build-dependent. | Changing report paths, global/per-thread buffers or instrumentation requires profiling-specific handoff and lock audit. Keep group diagnostic file generation within detection grouping. | Live configuration high, about 5–10 files, medium to high maintenance. | Medium / medium. Builds with/without profiling, report formats, aggregation and disabled modes. |
| **Offline rule analysis** | Run the analysis operation separately. These options control report generation for that invocation. | No live state to migrate. Group-dump diagnostics for online grouping build are a different feature. | No live patch. | Low / low. Verify generated reports with known rules. |
| **Engine topology** | Restart for live worker counts, affinity policy as a group, runmode, scheduler and packet pool sizing. | Thread topology changes require queue rewiring and flow ownership continuity. Thread affinity alone might later be split into an OS-specific runtime command. | Live topology very high, about 10–20+ files, high maintenance. | High / high. Affinity failures, in-flight queues, flow ordering, process shutdown and runmode variants. |
| **Bootstrap** | Restart for daemon/process identity, connection endpoint, Landlock, process limits, early plugin/Lua registration and startup modes. | Privilege and sandbox transitions can be irreversible inside the process. Some also constrain what a reload can open later. | No generic live patch. | Startup-level coverage. Verify per platform/mode and privilege configuration. |
| **Config inputs** | Resolve the running instance's source and overrides during every candidate read. Includes can contribute to the selected group. No separate runtime reload of the include directive is needed. | Isolated candidate tree, one parse/validation failure with active generation preserved. Relative paths, include order and command-line final overrides are part of equivalence. | Common plumbing medium, about 3–6 files; higher if loader APIs need extraction. | Medium / medium. Relative/nested includes, command-line includes and overrides, missing files, duplicate/malformed values, no unrelated edits applied. |


## 3. Proposed Unix command

After saving the instance's YAML and includes, send a blocking request over its existing Suricata control socket.

```sh
suricatasc -c 'config-reload flow-timeouts'
suricatasc -c 'config-reload detect-grouping'
suricatasc -c 'config-reload memcap flow'
```

The last form selects one memory-cap owner. Command and group names are proposed. Wire the command and its argument schema into both the C Unix socket handler and the Rust suricatasc client. Use the same socket path selection as other `suricatasc` operations. The running process chooses its own config files. There is no client-supplied path. Existing `reload-rules` and `memcap-set` remain available. A known restart-only group returns a specific restart-required error. An unsupported group or owner returns an argument error.

Example success payload after flow policy is live and managers have completed the first reconciliation pass.

```json
{"return":"OK","message":{"group":"flow-timeouts","generation":7,"changed":true}}
```

A no-op can return the existing generation and `changed: false`. A validation or preparation failure returns `NOK` and a group-specific explanation. A detected error after publication is a recovery incident. An implementation must design commit barriers and owner handoffs so it does not report a rollback after workers have already acted on a new policy. A disconnected client does not roll back a request that crossed the commit point. TODO decide whether to expose the last request/generation via an additional status query or existing counters. For future-only policies approved as exceptions, completion must describe the boundary and any remaining old state.

### Request lifecycle

1. **Resolve and stage.** Start from the running instance's source paths, config directory, startup `--include` sequence and final `--set` overrides. Parse into isolated state with source context for errors. Select and validate just the requested group using the other groups' currently effective settings where dependencies require them. YAML syntax still has to parse across the source files. A syntactically valid edit outside the selected group does not become active through this command.
2. **Prepare the candidate.** Reuse each owner's validation and preparation code where it can be made side-effect-free, including startup defaults for deleted settings. For grouping, a dedicated build receives staged grouping plus the last accepted rule inputs. TODO define how unchanged on-disk rule source contents are guaranteed, for example by retaining approved inputs or rejecting a rebuild when the sources have changed. Silently importing concurrent edits to rules would violate group isolation.
3. **Commit with the owner.** Publish a typed configuration generation or update one independently owned scalar. Perform fallible preflight before publication. Keep the current generation reachable until readers quiesce. Publish paired settings together, such as normal and emergency timeouts. Avoid holding coordinator or configuration locks while waiting for worker acknowledgements.
4. **Reach the completion boundary.** Wait for the relevant workers/managers or for the owner to confirm its local update. For flow timeouts, make deadline invalidation generation-aware, wake all managers, use their normal row/flow lock order, and wait for one paced reconciliation pass before success. Keep steady-state packet readers free of a control-plane mutex. For detection, reuse the existing thread replacement and idle-thread wake logic and report the actual candidate outcome.
5. **Record and reply.** Emit the group and generation for operational verification. Keep `conf-get` semantics explicit because it reads the config tree and may otherwise report startup values after a typed-state reload. TODO choose a minimal typed status/readback surface before implementation.

A rule rebuild is not a no-cost side effect of a group command. Stock `ruleset-reload-rules` reads a YAML subtree for rebuild, but priority-port and related grouping reads use the startup root. A stock reload can also reread rule contents and touch datasets/reputation. Reuse its engine publication machinery when rebuilding detection and audit the build inputs independently. Treat stock socket "done" as its current completion acknowledgement. The grouped command needs a true success or failure signal from the owner.

[Socket registration](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/unix-manager.c#L1086) · [Rule-build config and publication](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/detect-engine.c#L4806) · [Worker handoff](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/detect-engine.c#L2288) · [Grouping reads](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/detect-engine.c#L2988)

### Interaction with existing controls

| Existing control or overlap | Proposed coordination |
|---|---|
| `reload-rules`, `ruleset-reload-rules`, `ruleset-reload-nonblocking`, `SIGUSR2` | Run through one detection coordinator for candidate preparation/commit. A regular rule rebuild should consume the current active grouping and compatible parser/matcher settings. A group rebuild should consume the current accepted rules. Explicitly handle request arrival while a build is in flight so neither command silently reverts the other. |
| Tenant reloads | Include tenant attach/detach/rebuild in detection coordination. These currently have a different handler path. Define whether global grouping applies to tenant engines and how tenant overrides are preserved. TODO verify and specify multi-tenant completion semantics. |
| `memcap-set` | Route direct and YAML-backed updates for an owner through the same serialization and precedence contract. The last successful request for that owner wins. Flow policy changes reconcile against the current cap/emergency mode. |
| Dataset updates, reputation, thresholds | Coordinate where the selected group and rule build share registries. A configuration parse cannot justify changing live registries ahead of candidate validation. |
| `reopen-log-files`, `SIGHUP` | Keep existing rotation semantics. Serialize rotation with output sink publication and retirement. Independent detection reconfiguration can proceed without an output lock. |
| Existing traffic, expiry and stats/output work | Packet and manager threads continue under their owning locks and generations. A successful command can delimit future processing. Changes cannot undo external packets, prior verdicts or records. |
| Other grouped reload requests | A single control-plane executor is simplest initially. It serializes request ordering without stopping packet threads. Later, independent owners can prepare in parallel with explicit dependency checks. Select a deterministic response for contention. If a socket callback would otherwise block the socket service loop, use async result delivery or document and test that limitation. |
| Shutdown | Cancel candidates that have not committed, unblock request waiters, and finish quiescence through shutdown ownership. Check for deadlocks with an idle worker and with a reload waiting for managers. |

### Implementation and test boundaries

| Area | Verification |
|---|---|
| **Shared plumbing** | Unit-test group dispatch, unknown/restart-only group results, whole-file syntax failures, group-local validation, repeat/no-op, relative/command-line includes, final override precedence, cross-group isolation, and cancel/wait lifecycle. Validate parse contexts remain isolated from stock reloads. |
| **State-sensitive groups** | Unit-test readers and owners with injected time and controlled scheduling. Stress repeated reload with active and idle workers, failed preparation, delayed acknowledgement, signal and socket overlap, and shutdown. Use supported sanitizer builds for lifetime and race checks. |
| **Suricata-Verify** | Use packet fixtures for stable behavior, rule IDs, EVE fields, counter values, and candidate config validation. Use the same running process for before/edit/reload/after tests. The in-tree Unix harness provides the socket pattern. Verify whether the external runner supports editing between phases directly. Use a live namespace or gated replay when continuous existing-flow state matters. Independent PCAP jobs should only be used to claim continuity after proving their lifecycle preserves the relevant state. |
| **Operational cost** | On representative rules and flows, measure candidate build/commit time, peak RSS, packet loss or IPS latency, manager sweep duration, expiration/recycler backlog, output throughput and sink descriptors. Priority changes can rebuild a large ruleset even though they alter just two YAML keys. |
| **Mergeability** | Keep the socket dispatcher and typed group handlers small. Reuse existing candidate parsers and worker handoff interfaces. Avoid changing global config lookup semantics for the whole engine. Keep a focused patch per group on top of shared plumbing. Prefer restart boundaries for changes that would otherwise fork broad upstream worker or parser internals. |

[Unix harness](https://github.com/OISF/suricata/blob/suricata-8.0.5/qa/unix.sh#L21) · [Live firewall reload harness](https://github.com/OISF/suricata/blob/suricata-8.0.5/qa/live/netns/nfq-fw-netns-route.sh#L238) · [Suricata-Verify CI use](https://github.com/OISF/suricata/blob/suricata-8.0.5/.github/workflows/builds.yml#L1629)

### Source landmarks for state ownership

| Area | Tagged source |
|---|---|
| Flow parsing, derived emergency values, existing-flow and bucket caching | [Flow timeout initialization](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/flow.c#L743) · [Flow-state cache](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/flow.c#L1170) · [Manager bucket scheduling](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/flow-manager.c#L432) · [Manager wait](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/flow-manager.c#L978) |
| Per-owner memory caps and flow spare management | [Cap registry](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/runmode-unix-socket.c#L92) · [Spare target management](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/flow-manager.c#L865) |
| Defrag, OS policy, and TCP/HTTP active state | [Defrag policy map](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/defrag-config.c#L38) · [Defrag tracker setup](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/defrag-hash.c#L127) · [Host OS map](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/util-host-os-info.c#L244) · [TCP session setup](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/stream-tcp.c#L977) · [HTTP state config reference](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/app-layer-htp.c#L720) |
| Parser registration, output contexts and metrics | [Parser initialization](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/app-layer.c#L1080) · [Logger registration](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/runmodes.c#L613) · [Logger worker stores](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/output.c#L799) · [Stats wait and timing](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/counters.c#L378) · [Flush thread](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/log-flush.c#L37) |
| Rules, grouping, thresholds, failure paths and input precedence | [Grouping score](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/detect-engine-build.c#L1061) · [Rule-file load](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/detect-engine-loader.c#L325) · [Dataset reload](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/datasets.c#L531) · [Reputation load](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/reputation.c#L516) · [YAML includes](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/conf-yaml-loader.c#L115) · [Final override handling](https://github.com/OISF/suricata/blob/suricata-8.0.5/src/conf.c#L305) |

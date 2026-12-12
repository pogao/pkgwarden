# Deploy pkgwarden

This guide builds and runs pkgwarden, puts it behind TLS, opens the network paths it needs, and explains its logs, its metrics, and its limits. For every flag, see the [configuration reference](configuration.md).

## Build and run the container image

Build the image from the repository root, then run it:

	docker build -t pkgwarden .
	docker run -p 8080:8080 pkgwarden

To label the image with a version, pass the `VERSION` build argument. pkgwarden reports it in the `version` label of `pkgwarden_build_info`. Without it, the label is `(devel)`, because the build context leaves out `.git`:

	docker build --build-arg VERSION="$(git describe --tags --always --dirty)" -t pkgwarden .

The `Dockerfile` builds a static binary with `golang:1.27-alpine` and `CGO_ENABLED=0`, then copies it into an empty `scratch` image together with the CA certificate bundle from the build image. The final image holds only those two files. It has no shell, no package manager, no `/tmp`, and no time zone data, none of which pkgwarden uses. The container runs as user and group 65532, listens on port 8080, and has `/pkgwarden` as its entrypoint. The user is numeric, so Kubernetes `runAsNonRoot: true` accepts the image. The CA bundle is as recent as the `golang:1.27-alpine` image the build used, so rebuild to pick up certificate changes.

To pass flags, put them after the image name:

	docker run -p 8080:8080 pkgwarden -cooldown 72h -log-level debug

To pass settings as environment variables instead, use `-e`:

	docker run -p 8080:8080 -e PKGWARDEN_COOLDOWN=72h -e GITHUB_TOKEN pkgwarden

## Build for several architectures

The `Dockerfile` cross-compiles. It runs the Go toolchain on the build machine's platform and sets `GOOS` and `GOARCH` from the target platform, so no emulation is needed.

To build one other architecture into your local image store, run this:

	docker buildx build --platform linux/amd64 --load -t pkgwarden:amd64 .

To build a multi-architecture image, create a builder that uses the `docker-container` driver, then build and push:

	docker buildx create --name multiarch --driver docker-container --use
	docker buildx build --platform linux/amd64,linux/arm64 \
		-t registry.example.com/pkgwarden:latest --push .

The default `docker` driver refuses a multi-platform build with `ERROR: failed to build: Multi-platform build is not supported for the docker driver.` unless the containerd image store is turned on.

## Run from source

You need Go 1.27.3 or later, as `go.mod` states. To run pkgwarden directly, run this from the repository root:

	go run ./cmd/pkgwarden -listen :8080

To build a binary, run this. The `bin/` directory is ignored by git.

	go build -o bin/pkgwarden ./cmd/pkgwarden
	./bin/pkgwarden -listen :8080

## Serve it over TLS

pkgwarden serves plain HTTP only. To serve HTTPS, put a reverse proxy or a load balancer in front of it and terminate TLS there.

1. Forward every path to pkgwarden unchanged, and keep the `Host` header.
2. Set `-public-url` to the address clients use, such as `-public-url https://pkgwarden.example.com`. pkgwarden writes it into npm tarball links, PyPI file links, and Cargo's `dl` URL.
3. If you cannot set `-public-url`, send `X-Forwarded-Proto: https` from the proxy. pkgwarden then builds links from that scheme and the `Host` header. It ignores `X-Forwarded-Host`.

If you serve pkgwarden under a path, such as `https://example.com/pkgwarden/`, include the path in `-public-url` and have the proxy strip it before it forwards the request. pkgwarden expects its routes at the server root.

A large download can take as long as it needs while the client keeps reading. Make sure the proxy in front allows the same. pkgwarden closes the connection of a client that takes more than a minute to accept more of a download, or of any other response it streams from upstream, and ends the upstream request. That frees the request's place under [`-max-in-flight`](configuration.md#-max-in-flight) and the memory it buffers. A client that stops reading, such as an install stopped with Ctrl-Z, is dropped this way. How much a slow client must read before pkgwarden can write more depends on the kernel's socket buffers. Over loopback, a client reading 64 KiB a second got data in bursts about 14 seconds apart on Linux and 5 seconds apart on macOS. On Linux that is about 900 KiB per burst, so a client that reads slower than about 15 KiB a second can be dropped.

## Allow outbound traffic

pkgwarden fetches everything at request time. It needs HTTPS access to these hosts:

| Host | Used for | When |
| --- | --- | --- |
| `registry.npmjs.org` | npm metadata, tarballs, `npm audit`, other npm requests, and checks of npm names in GitHub advisories | Always |
| `api.npmjs.org` | npm weekly download counts | Always |
| `pypi.org` | The PyPI JSON API and the root simple index | Always |
| `files.pythonhosted.org` | PyPI distribution files | Always |
| `pypistats.org` | PyPI weekly download counts | Always |
| `rubygems.org` | RubyGems metadata, compact index files, and gems | Always |
| `proxy.golang.org` | Go module lists, `.info`, `.mod`, and `.zip` files | Always |
| `index.crates.io` | Cargo sparse index files | Always |
| `crates.io` | Crate metadata, publishers, and download counts | Always |
| `static.crates.io` | Crate files | Always |
| `api.osv.dev` | OSV advisory queries | Unless `-osv-url` points elsewhere |
| `api.github.com` | GitHub Advisory Database queries | When `-ghsa-token` is set |
| `codeload.github.com` | The OpenSSF malicious-packages archive | When `-openssf` is set |
| `index.golang.org` | The Go module index, for first-seen times | When `-go-index` is set |

pkgwarden reads `HTTPS_PROXY`, `HTTP_PROXY`, and `NO_PROXY` for its outbound requests.

Clients need to reach pkgwarden only, with one exception. Go clients also contact `sum.golang.org`, because pkgwarden does not serve the checksum database. See [Go](package-managers.md#go).

These timeouts apply to outbound requests:

| Step | Timeout |
| --- | --- |
| Opening a TCP connection | 10 seconds |
| The TLS handshake | 10 seconds |
| Waiting for response headers | 60 seconds |
| A shared metadata fetch, body included | 2 minutes |
| A shared advisory lookup, all sources together | 30 seconds |
| A download count from `api.npmjs.org`, `pypistats.org`, or the RubyGems gem API | 5 seconds |

pkgwarden reads at most 128 MiB of a metadata document and drops the rest. A JSON document cut this way fails to parse.

## Give it enough memory

pkgwarden's memory has five parts:

- The metadata cache, which holds at most `-metadata-cache-bytes` (default 256 MiB). The budget also counts the rewritten npm packuments that pkgwarden keeps, so with `-public-url` set a cached packument takes about twice its size. Without it, each address that clients use to reach pkgwarden adds a copy, and the copies of one packument take at most half the budget together.
- Rewriting npm packuments. To answer a packument request, pkgwarden parses the packument and writes it out again without the blocked versions. The rewrite needs about ten times the packument's size in memory while it runs. Concurrent requests for the same packument share one rewrite. pkgwarden rewrites at most 64 MiB of different packuments at a time, or one larger packument alone, so their rewrites wait for each other instead of adding up.

  pkgwarden keeps the result with the cached packument, one for each address that clients use to reach pkgwarden. With `-public-url` set, that is one for each packument. A later request uses the kept result while the packument stays in the cache and its blocked versions stay the same. Otherwise pkgwarden rewrites it again, so a release that leaves its cooldown appears in the next response. When a result does not fit in the half of the budget that a packument's copies share, pkgwarden does not keep it, and every request that needs it runs the rewrite again. At the default budget, that happens to renovate when clients reach pkgwarden at two addresses. In one run on 2026-11-28, each renovate request from the second address took 993 to 1,050 ms and allocated about 975 MB. With `-public-url` set, both addresses used one kept result, and the same requests took 26 to 34 ms.
- The responses in progress, each about the size of the document it sends. Concurrent responses with the same packument share one copy of it.
- The connections in progress. pkgwarden uses 60 to 90 KiB for each one while its request runs, however many releases the package has. The kernel also keeps a send buffer for each connection that is still sending a response, and the container's memory limit counts it. In the runs below, these buffers held 70 to 150 KiB per connection. [`-max-in-flight`](configuration.md#-max-in-flight) caps how many requests are in progress at once.
- The downloads whose clients read slower than the registry sends. pkgwarden's HTTP/2 client buffers up to 512 KiB of each one ahead of the client, on top of the memory of its connection. A download holds the buffer only while more of it remains than the sockets to the client can take, so small files, such as most npm tarballs, do not. `-max-in-flight` counts these downloads, but the 250 KiB per request that its default allows for does not cover the buffer, so at the default of 4608, slow downloads could buffer up to 2.25 GiB. A client that stops reading holds its buffer for at most a minute. See [Serve it over TLS](#serve-it-over-tls). In three runs on 2026-12-12, 64 stalled downloads of a 64 MiB tarball from a local fake registry added 38.4 MiB of live heap, 0.6 MiB each. Before pkgwarden set the buffer, which Go makes 4 MiB, the same test added 263 MiB.

The largest packument in common use is renovate's, at about 75 MB. In five runs on 2026-11-14, pkgwarden cycled 25 of the largest packuments on npm, about 405 MiB in all, through its cache twice, so the cache filled and dropped documents. Then, while a third cycle ran, it answered 16 concurrent packument requests and 16 concurrent tarball requests for renovate. Its resident memory peaked between 1.26 and 1.41 GiB. With `GOMEMLIMIT=1600MiB`, it peaked between 1.27 and 1.37 GiB.

Many concurrent clients add to that. On 2026-11-15, pkgwarden ran in a 2 GiB container with `GOMEMLIMIT=1600MiB` on 4 CPUs, with typescript's 16 MB packument in its cache. A load generator on other CPUs kept a fixed number of requests for that packument in flight for 20 seconds. In two runs at each size, every request succeeded with 4,096 clients and with 8,192 clients. The container's memory peaked between 1.15 and 1.22 GiB with 4,096 clients, and between 1.52 and 1.76 GiB with 8,192 clients. With 16,384 clients, it reached the 2 GiB limit, and most requests timed out before the network delivered their 16 MB. These runs had no limit on requests in progress, as with `-max-in-flight 0`.

Past `-max-in-flight`, pkgwarden answers 503 instead of working on the request, and closes the connection. The memory of the requests in progress then grows with `-max-in-flight`, not with the number of clients. The same bench ran with the default of 4608 and the settings below. With 4,096 clients, no request was refused and the container's memory peaked at 1.05 GiB. In three runs with 16,384 clients, memory peaked between 1.24 and 1.37 GiB, and in two runs with 32,768 clients at 1.39 and 1.50 GiB. The container never reached its limit, and every request got either the packument or a 503. Each request in progress costs about 250 KiB, so add that much memory for each request you allow past 4608, or lower `-max-in-flight` for more headroom.

Before pkgwarden kept rewritten packuments, it rewrote the packument again for each request that did not overlap a rewrite already running, and the same runs peaked as high as 1.97 GiB, within 26 MiB of the limit. Expect peaks closer to those when clients request many packuments that are not yet rewritten, or whose rewrites the cache has no room to keep.

The kernel's send buffers count toward the container's limit, but Go cannot see them, so `GOMEMLIMIT` does not cover them. They grow with the responses still being sent. In the runs above they held up to 575 MiB, and in the earlier runs up to 760 MiB. Before rewrites were kept, the bench reached the 2 GiB limit with 32,768 clients and `GOMEMLIMIT=1600MiB`, even with `-max-in-flight 4096`. With `GOMEMLIMIT=1200MiB`, one of nine runs at the default reached it.

Give the container 2 GiB of memory, and set `GOMEMLIMIT` to about half the limit, so that the Go garbage collector works harder before the container runs out. If pkgwarden needs more than `GOMEMLIMIT`, Go goes past it instead of failing, and spends more CPU on garbage collection.

	docker run -p 8080:8080 -m 2g -e GOMEMLIMIT=1000MiB pkgwarden

On Kubernetes, set `resources.limits.memory` and the `GOMEMLIMIT` environment variable the same way. If you change `-metadata-cache-bytes`, change the limit by the same amount. With `-go-index`, add about 100 MiB for a 7-day cooldown, and more for a longer one. See [What it costs](cooldown.md#what-it-costs).

## Read the logs

pkgwarden writes one JSON object per line to stderr. Each line has `time`, `level`, and `msg`. A line logged while pkgwarden handles a request also has `request_id`, right after `msg`. It is the same ID that the response carries in `X-Request-Id`. To follow one request through these lines, see [Follow one request through the logs](observability.md#follow-one-request-through-the-logs).

pkgwarden logs these messages:

| `msg` | Level | Meaning | Other fields |
| --- | --- | --- | --- |
| `listening` | INFO | pkgwarden bound its ports and started serving. `addr` is the bound address, so `-listen :0` shows the port the system picked. `metrics_addr` is where `/metrics` is served, which is `addr` unless `-metrics-listen` is set. | `addr`, `metrics_addr`, `cooldown`, `ghsa`, `openssf`, `go_index`, `heuristics` |
| `request` | INFO, DEBUG for `/healthz` and `/metrics` | pkgwarden finished a response. `path` has no query string. `bytes` counts the body pkgwarden sent. `decision` is the `X-Pkgwarden-Decision` header, left out when the response did not go through the policy. | `method`, `path`, `status`, `bytes`, `duration_ms`, `ecosystem`, `decision`, `user_agent`, `remote_addr` |
| `upstream` | INFO | pkgwarden got a response, or an error, from a registry or advisory source. `path` has no query string. `content_length` is left out when upstream did not send one. `duration_ms` runs until the response headers arrived. No header value is logged. | `method`, `host`, `path`, `status`, `content_length`, `duration_ms`, or `err` instead of `status` |
| `blocked` | INFO | pkgwarden answered a request with 403. | `ecosystem`, `package`, `version`, `stage`, `rules`, `reasons` |
| `serving with warnings` | WARN | pkgwarden served a response whose verdict was `warn`. | `ecosystem`, `package`, `version`, `stage`, `rules`, `reasons` |
| `hiding every version` | INFO | pkgwarden served an empty RubyGems info file for a gem blocked at package level. | `ecosystem`, `package`, `stage`, `rules`, `findings` |
| `artifact relay interrupted` | WARN | Copying a package file to the client failed partway, such as when the client disconnected or took more than a minute to accept more of the file. | `ecosystem`, `package`, `version`, `bytes`, `err` |
| `advisory dataset refresh failed` | ERROR | An OpenSSF download or parse failed. The previous index stays in use, and pkgwarden retries with backoff. | `source`, `err` |
| `go index synced` | INFO | The first read of the Go module index reached the end of the feed, so first-seen times are now in force. Logged once. | `versions`, `pages`, `duration` |
| `go index sync failed` | ERROR | A read of the Go module index failed. Until a read succeeds, requests do not wait for the index, and Go releases whose index entries pkgwarden has not read are judged by their commit time. The next read starts 1 second after the failure if a request asked for a read while the failed read ran, and 30 seconds after it otherwise. | `err` |
| `go index behind, judging by commit time` | WARN, DEBUG until the first read of the index finishes | pkgwarden had not read the module index past a Go request's `.info` fetch when it judged the request, and at least one release with a publish time had no entry that pkgwarden had read, so its commit time judged it. Releases whose entries pkgwarden had read still got their first-seen times, so the request can still get 403 `first seen upstream`. A request in which every release with a publish time had a first-seen time logs nothing. At WARN, the feed did not catch up within 10 seconds, the last read failed, or pkgwarden was shutting down, and `pkgwarden_go_index_fallbacks_total` counts the request. `index_newest` is the time of the newest entry read. | `module`, and `index_newest` at WARN |
| `metadata cache hit` | DEBUG | pkgwarden answered a metadata fetch from its cache, with no upstream call. | `url` |
| `joined in-flight fetch` | DEBUG | A metadata fetch shared the upstream call that another request started. That call's `upstream` line carries the other request's ID. | `url` |
| `advisory cache hit` | DEBUG | pkgwarden answered an advisory lookup from its cache, with no upstream call. | `ecosystem`, `package` |
| `pypi download count unavailable` | DEBUG | pypistats did not answer in time, or answered without a count. | `project`, `err` |
| `shutting down` | INFO | pkgwarden got `SIGINT` or `SIGTERM`. It stops accepting connections and exits once the requests in progress finish. See [Stop it](#stop-it). | `signal` |
| `exiting` | ERROR | pkgwarden stopped because of an error. | `err` |

`version` is left out of `blocked` and `serving with warnings` when the verdict covers the whole package. `stage` is `metadata` or `artifact`, as in [Label values](observability.md#label-values). `rules` lists each rule behind the decision once. `reasons` holds the findings at the verdict's decision, as `<rule>: <reason>` joined with `; `. Unlike the 403 body and the `X-Pkgwarden-Warning` header, it is not shortened. `findings` holds the full finding objects.

The `listening` line was captured on 2026-11-14 and the others on 2026-11-07. The long ones are trimmed with `...`:

	{"time":"2026-11-14T11:42:25.422739-05:00","level":"INFO","msg":"listening","addr":"127.0.0.1:52603","metrics_addr":"127.0.0.1:52603","cooldown":"168h0m0s","ghsa":false,"openssf":false,"go_index":false,"heuristics":true}
	{"time":"2026-11-07T18:36:32.255631-05:00","level":"INFO","msg":"upstream","request_id":"f3b81df0468fbbea48d308745598b8ed","method":"GET","host":"crates.io","path":"/api/v1/crates/smallvec","status":200,"duration_ms":233.876}
	{"time":"2026-11-07T18:36:32.456401-05:00","level":"INFO","msg":"blocked","request_id":"f3b81df0468fbbea48d308745598b8ed","ecosystem":"cargo","package":"smallvec","version":"1.6.0","stage":"artifact","rules":["advisory/vulnerability"],"reasons":"advisory/vulnerability: GHSA-43w2-9j62-hq99 (critical vulnerability, via osv): Buffer overflow in SmallVec::insert_many https://osv.dev/vulnerability/GHSA-43w2-9j62-hq99"}
	{"time":"2026-11-07T18:36:32.456606-05:00","level":"INFO","msg":"request","request_id":"f3b81df0468fbbea48d308745598b8ed","method":"GET","path":"/cargo/api/v1/crates/smallvec/1.6.0/download","status":403,"bytes":244,"duration_ms":435.098,"ecosystem":"cargo","decision":"block","user_agent":"curl/8.7.1","remote_addr":"127.0.0.1:55999"}
	{"time":"2026-11-07T18:36:34.113278-05:00","level":"WARN","msg":"serving with warnings","request_id":"7a03613358de0b64d235462c9cbbf1f3","ecosystem":"pypi","package":"requests","version":"2.31.0","stage":"artifact","rules":["advisory/vulnerability"],"reasons":"advisory/vulnerability: GHSA-9hjg-9r4m-mvj7 (medium vulnerability, via osv): Requests vulnerable to .netrc credentials leak via malicious URLs https:/..."}
	{"time":"2026-11-07T18:36:34.761419-05:00","level":"INFO","msg":"hiding every version","request_id":"69a6fc7537a6c2da28e3936575013ffd","ecosystem":"rubygems","package":"nokogirl","stage":"metadata","rules":["heuristic/typosquat","heuristic/low-downloads","heuristic/score"],"findings":[{"rule":"heuristic/typosquat","decision":"block","reason":"resembles popular package \"nokogiri\" (one edit away)"},...]}

pkgwarden does not log successful OpenSSF refreshes. A shutdown logs `shutting down` when it starts and nothing more when it ends cleanly. Every response with a `warn` verdict logs its own line. A package-level warning therefore appears once for the metadata document and once for each download.

## Scrape it with Prometheus

pkgwarden serves Prometheus metrics at `/metrics`. [Metrics and request tracing](observability.md) lists every metric with example queries.

`/metrics` is as open as every other route, because pkgwarden has no authentication. To serve it on a port that package managers cannot reach, start pkgwarden with `-metrics-listen` and publish that port only to your monitoring network:

	docker run -p 8080:8080 -p 127.0.0.1:9090:9090 pkgwarden -metrics-listen :9090

Then add a scrape job to `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: pkgwarden
    static_configs:
      - targets: ["pkgwarden.internal:9090"]
```

Without `-metrics-listen`, scrape the main port, such as `pkgwarden.internal:8080`. Scrapes of `/metrics` log their `request` line at debug, so they do not fill the log at the default level.

## Check its health

`GET /healthz` returns 200 and `ok`. It does not contact any upstream, so it shows only that the process is serving. To see whether upstreams and advisory sources answer, watch `pkgwarden_upstream_requests_total` instead. See [Example queries](observability.md#example-queries). The image has no shell or `curl`, so use your orchestrator's HTTP probe rather than a command inside the container.

## Stop it

pkgwarden stops on `SIGINT` or `SIGTERM`. It logs `shutting down`, stops accepting connections, waits for every request in progress however long it takes, and exits with status 0. A second signal stops it at once. With `-metrics-listen`, `/metrics` keeps answering until the requests on the main listener finish.

pkgwarden cannot catch `SIGKILL`, so the time your orchestrator waits before it sends `SIGKILL` is the limit on a drain. `docker stop` sends `SIGTERM` and kills the container when its stop timeout runs out. A container started without a stop timeout gets the Docker daemon's default. That default is 10 seconds unless the daemon sets `default-stop-timeout`, and Docker Desktop sets it to 3 seconds. To give downloads a known limit, start the container with `--stop-timeout`, in seconds:

	docker run -p 8080:8080 --stop-timeout 120 pkgwarden

To set the limit for one stop instead, pass it to `-t`:

	docker stop -t 120 <container>

## Stop it on Kubernetes

To stop a pod, Kubernetes sends `SIGTERM`, and it sends `SIGKILL` when `terminationGracePeriodSeconds` runs out. The grace period is 30 seconds by default. Set it above the time your slowest download takes.

When a pod starts to stop, Kubernetes removes it from the Service endpoints. kube-proxy and ingress controllers learn of the removal a moment later, and until then they still send new connections to the pod. If pkgwarden has already stopped accepting connections, those clients get a connection error. To close that gap, add a `preStop` hook that sleeps for 5 seconds. Kubernetes sends `SIGTERM` after the sleep, and pkgwarden keeps serving during it. The sleep counts against the grace period, so add its 5 seconds to the time of your slowest download.

The image has no shell, so an `exec` hook that runs `sleep` cannot work. Use the `sleep` action instead. It needs Kubernetes 1.30 or later. The readiness probe below uses `/healthz`, as [Check its health](#check-its-health) describes:

```yaml
spec:
  terminationGracePeriodSeconds: 120
  containers:
    - name: pkgwarden
      image: registry.example.com/pkgwarden:latest
      ports:
        - containerPort: 8080
      lifecycle:
        preStop:
          sleep:
            seconds: 5
      readinessProbe:
        httpGet:
          path: /healthz
          port: 8080
```

## Secure it

- pkgwarden has no authentication. Anyone who can reach the port can install packages through it, read verdicts from `/api/v1/check`, read `/metrics`, and make it send requests to the public registries. Expose it only on a private network, or put an authenticating proxy in front of it. `-metrics-listen` moves `/metrics` to its own port.
- The logs name every package that clients request, with the client's address and user agent. Treat them as you treat an access log.
- pkgwarden never forwards client credentials upstream. Each adapter copies only named headers, such as `Accept`, `Range`, and conditional headers. An `Authorization` header sent to pkgwarden stays there.
- The GitHub token goes only to `api.github.com`. pkgwarden refuses a pagination link to any other host.
- `pkgwarden -h` never prints a token. The help text names `$GITHUB_TOKEN` as the default of `-ghsa-token`.
- PyPI file links never carry an upstream URL. pkgwarden looks each file up in PyPI's metadata and serves it only from `files.pythonhosted.org`.

## Know its limits

- pkgwarden stores no artifacts. Every allowed download streams from the upstream registry. When a registry is down, installs from it fail.
- Each upstream response, a download or a metadata document, arrives at most at 512 KiB per round trip to its host, because pkgwarden lets at most that much of it be in transit (see [Give it enough memory](#give-it-enough-memory)). That is about 26 MB/s at 20 ms, 17 MB/s at 30 ms, and 5 MB/s at 100 ms, so renovate's 75 MB packument takes at least 4.3 seconds to fetch at 30 ms. Concurrent responses each get that much. On a link with a 30 ms round trip to registry.npmjs.org and about 11 MB/s of bandwidth, a 40 MB tarball downloaded as fast as with Go's default of 4 MiB. The 512 KiB is fixed, so a deployment far from the registries cannot raise it.
- Every cache is in memory and empty after a restart, so the first requests after a restart are slower.
- pkgwarden rewrites at most 64 MiB of different npm packuments at a time, so a packument request that arrives behind several large rewrites waits for them. A packument needs a rewrite each time it enters the metadata cache, so a packument that the cache dropped needs a new one. It needs another rewrite when its blocked versions change, and one for each address that clients use to reach pkgwarden. When the cache has no room to keep the result, every request for that packument needs a rewrite. In five runs, 16 concurrent requests for 16 of the largest packuments, all cached and none rewritten yet, took 3.5 to 3.7 seconds to finish. A request for left-pad sent 0.5 seconds into them took 2.7 to 2.9 seconds. Concurrent requests for the same packument share one rewrite, so 16 concurrent requests for renovate's 75 MB packument took 1.1 to 1.2 seconds, and a left-pad request sent meanwhile took about 0.4 seconds. See [Give it enough memory](#give-it-enough-memory).
- The upstream registries are fixed to the public ones. pkgwarden cannot front a private registry.
- The RubyGems legacy indexes pass through unfiltered. See [Bundler and gem](package-managers.md#bundler-and-gem).
- The popular-package lists for typosquat detection are built into the binary. Refreshing them needs a new build. See [Refresh the popular-package lists](development.md#refresh-the-popular-package-lists).

# Getting started

This guide takes you from an empty computer or server to an application that is protected by wafvox. You install everything yourself with `make install`; nothing runs on someone else's service. Every command below runs in a terminal. Commands for the installation run in the directory of the repository.

The reference for every detail is [installation.md](installation.md); settings of every component are in [configuration.md](configuration.md).

## Contents

1. [What gets installed](#what-gets-installed)
2. [Prerequisites](#prerequisites)
3. [Get the code](#get-the-code)
4. [Install](#install)
5. [Create the first administrator](#create-the-first-administrator)
6. [Connect a site](#connect-a-site)
7. [Prove the host name](#prove-the-host-name)
8. [Analyse first or protect now](#analyse-first-or-protect-now)
9. [Start the agents](#start-the-agents)
10. [Your own NGINX or Apache in front](#your-own-nginx-or-apache-in-front)
11. [The first endpoint](#the-first-endpoint)
12. [The protection test](#the-protection-test)
13. [Observe then enforce](#observe-then-enforce)
14. [Worked example on one machine](#worked-example-on-one-machine)
15. [Connect an AI provider](#connect-an-ai-provider)
16. [Model settings of the agents](#model-settings-of-the-agents)
17. [Everyday pages](#everyday-pages)
18. [Commands](#commands)
19. [Mail](#mail)
20. [Upgrade remove and start over](#upgrade-remove-and-start-over)
21. [Where data and secrets live](#where-data-and-secrets-live)
22. [Ports and network access](#ports-and-network-access)
23. [Troubleshooting](#troubleshooting)
24. [Accounts](#accounts)

## What gets installed

| Part | What it does | Started by |
|---|---|---|
| Panel | The web interface at `https://localhost:7442` | `make install` |
| Control plane | Keeps sites, policies, agents, events and accounts; signs the policy the agents load | `make install` |
| Worker, PostgreSQL, state store | Background jobs, the database and the shared counters of the agents | `make install` |
| Two agents (`agent`, `agent2`) | Check every request against the published policy and forward allowed requests to your application | `make install-agent` |
| Bundled NGINX entry | An NGINX in front of the agents at `https://localhost:7444`, ready to use | `make install-agent` |

All of it runs in Docker containers of the Compose project `wafvox`. Go, Node and PostgreSQL are not needed on your machine.

A request to your application takes this path when your own NGINX sits in front:

```
client -> your NGINX or Apache (your certificate) -> agent or agent2 (127.0.0.1:7448 and :7449) -> your application
                                                         |
                                                   control plane (policy, events)
```

The agents decide each request locally; the control plane is not asked per request. What is allowed goes on to your application, what is refused never reaches it.

## Prerequisites

| Requirement | Minimum | Note |
|---|---|---|
| Operating system | Linux (x86_64, arm64) or macOS (Apple Silicon, Intel) | details in [platforms.md](platforms.md) |
| Docker Engine | 28.0 | on macOS inside Colima or Docker Desktop |
| Docker Compose plugin | 2.26 | the `docker compose` command |
| GNU Make | any GNU version | macOS ships GNU Make 3.81 |
| git | any | to get the code |
| Internet access | first run only | images and dependencies are downloaded |
| Python 3 | only for the sample application of the worked example | not needed by the product |

The smallest machine that runs the installation was not measured. Known to work: 6 to 8 processor cores, 8 GiB of memory and 40 GiB of disk for Docker.

### macOS with Colima

Colima runs Docker Engine in a small Linux virtual machine. This is the setup of the development machine.

1. Install the command line tools of Xcode; they bring `git` and GNU Make:

   ```
   xcode-select --install
   ```

2. Install Homebrew from [brew.sh](https://brew.sh), then Colima, the Docker client and its two plugins:

   ```
   brew install colima docker docker-compose docker-buildx
   ```

3. Let the Docker client find the plugins:

   ```
   mkdir -p ~/.docker/cli-plugins
   ln -sfn "$(brew --prefix)/opt/docker-compose/bin/docker-compose" ~/.docker/cli-plugins/docker-compose
   ln -sfn "$(brew --prefix)/opt/docker-buildx/bin/docker-buildx" ~/.docker/cli-plugins/docker-buildx
   ```

4. Start the virtual machine with enough room:

   ```
   colima start --cpu 8 --memory 8 --disk 40
   ```

   After a restart of the Mac, run `colima start` again before you use the installation.

### macOS with Docker Desktop

Install Docker Desktop from [docker.com](https://www.docker.com/products/docker-desktop/); it contains Docker Engine and the Compose plugin. Run `xcode-select --install` for `git` and GNU Make. Docker Desktop is supported but was not verified for this project; see [platforms.md](platforms.md).

### Linux

1. Install Docker Engine with the Compose and Buildx plugins. The instructions for each distribution are at [docs.docker.com/engine/install](https://docs.docker.com/engine/install/); the short way is Docker's own script:

   ```
   curl -fsSL https://get.docker.com -o get-docker.sh
   sudo sh get-docker.sh
   ```

2. Let your user run Docker without `sudo`, then log out and log in again:

   ```
   sudo usermod -aG docker "$USER"
   ```

3. Install `git` and GNU Make. On Debian and Ubuntu:

   ```
   sudo apt-get update
   sudo apt-get install -y git make
   ```

The prerequisites are checked with `make preflight` once you have the code, see the next section.

## Get the code

Clone the repository:

```
git clone https://github.com/fatkz/wafvox.git wafvox
cd wafvox
```

Every command from here on runs in this `wafvox` directory. Check the prerequisites:

```
make preflight
```

Each line starts with `OK:` or `MISSING:`. A `MISSING:` line names what is wrong, for example a Docker Engine older than 28.0 or a `make` that is not GNU Make. On Linux the check also confirms that the source files are readable by other users, because the services read them under their own user ids; if not, it prints the `chmod` command that fixes it. Fix every `MISSING:` line before you go on.

## Install

```
make install
```

The command checks the prerequisites, creates the settings file `.local/install/install.env` (mode 0600, a copy of `deploy/compose/install.env.example`), builds the images, generates secrets and certificates, starts the database and the state store, applies the database migrations, starts the control plane, the worker and the panel, and waits until they are healthy. The first run builds every image and takes a while.

At the end it prints:

```
Panel             https://localhost:7442/login
Control plane     https://localhost:7443/healthz
Compose project   wafvox
Settings          /path/to/wafvox/.local/install/install.env
Local root certificate /path/to/wafvox/.local/install/pki/ca.crt
The certificate trust step is described in docs/installation.md; the system trust store is never changed automatically.
This installation starts empty: no site, no agent and no sample application.

==> Next step: open the setup link below in your browser to create the organization and the first administrator; the panel then asks for your application and where the firewall sits
first administrator setup link (valid for 30 minutes, single use), open it in the panel:
https://localhost:7442/setup?token=...
```

Running `make install` again is safe: secrets, data and the installation ID stay. To change ports or addresses before the first start, create the settings file with `sh scripts/install.sh env`, edit it, then run `make install`.

## Create the first administrator

1. Open the setup link in your browser. It is valid for 30 minutes and works once. When it expired, print a new one:

   ```
   make install-admin
   ```

2. The browser warns that the connection is not private. The certificate of the panel is issued by the root certificate of your installation, `.local/install/pki/ca.crt`, which your browser does not know yet. Either continue past the warning, or trust that root certificate once:

   | System | Command |
   |---|---|
   | macOS | `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain .local/install/pki/ca.crt` |
   | Debian, Ubuntu | `sudo cp .local/install/pki/ca.crt /usr/local/share/ca-certificates/wafvox-install.crt` and `sudo update-ca-certificates` |

   Firefox, and Chrome on Linux, keep their own list; import the file in the certificate settings of the browser. The private key of this root never leaves the Docker volume of the installation, and the root is only used for this installation.

3. The setup has four steps: **Welcome** (language and appearance), **Organization** (its name), **Administrator** (name, e-mail address, password and its confirmation) and **Review**. Press **Complete setup**. You are signed in, and because the organization has no site yet, the panel opens **Connect a site**.

There is no built-in account and no default password. Further people join by invitation, see [Accounts](#accounts).

## Connect a site

**Connect a site** guides you through five steps: **Add a site**, **Put firewall in front**, **Create first endpoint**, **See a sample result** and **Verify the connection**. You can leave the page and come back; it stays in the navigation.

The first step asks for your application:

| Field | What to enter | Example |
|---|---|---|
| Site name | A name for the panel, letters or digits | `Acme Shop` |
| Hostname | The public host name clients use | `shop.acme.test` |
| Application address | Where the application itself answers, without a path: `https://...` or, on a private address, `http://...` | `http://host.docker.internal:8090` |
| How traffic arrives | **Edge agent**, **Behind NGINX**, **Behind Apache HTTP Server** or **Decision service adapter** | **Behind NGINX** |
| Entry listener port | The port clients use on the entry: 443, or 1024 to 65535 | `10443` |
| Project name, Environment name | Optional; left empty, the project takes the site name and the environment the name of its kind | empty |
| Environment kind | Production, Staging or Test; in Production every publication needs the approval of a second member | `Test` |

Then press **Add site**.

The agents run in containers. For them `localhost` is the container itself, so an application on the same machine is reached as `host.docker.internal`. Such an application has to listen on an address the containers can reach, for example `0.0.0.0`; one that listens only on `127.0.0.1` cannot be reached.

Which placement to choose:

| Placement | Choose it when |
|---|---|
| Edge agent | Nothing else answers for the host name yet; clients reach the first agent on port 7445 |
| Behind NGINX | NGINX already answers for the host name; it sends every request through the agents |
| Behind Apache HTTP Server | Apache HTTP Server already answers for the host name |
| Decision service adapter | Traffic cannot be routed through the agents; the decision listener of the agents is not published by `make install`, see [installation.md](installation.md) |

## Prove the host name

The agents only join a site whose host name is proven to be yours. The step shows three ways:

| Way | What you do |
|---|---|
| DNS record | Publish the shown TXT record name and value, then press **Verify with DNS** |
| HTTPS file | Serve the shown file at the shown HTTPS address, then press **Verify with file** |
| Command on the installation machine | For a host name without a public DNS record, such as an internal or local one |

The command:

```
make install-confirm HOST=shop.acme.test
```

It prints `site shop.acme.test confirmed by the operator of the installation`. Press **Check again** on the page. Whoever can run this command controls the installation, which is why it counts as proof; the panel itself cannot request it.

## Analyse first or protect now

The guide then asks how unknown paths are treated:

- **Analyse first** switches the learning mode of the site on and publishes it. Requests to paths that have no route yet pass to your application and are recorded, so events and route suggestions fill up while the application keeps working. Unknown paths are not protected in this mode.
- **Protect now** leaves learning off: a path without a route is refused with `ROUTE_UNKNOWN`. It needs at least one endpoint.

Until one of them is published, the agents answer `503` with `{"error":"unavailable"}`. Learning is switched off later on the **Endpoints** page with **Switch learning off**.

## Start the agents

1. Press **Create join token**. The token is valid for 24 hours and lets the two agents join this site.
2. Run the two commands the page shows. The first asks for the token without showing it; paste it and press Enter. The second starts the agents:

   ```
   sh scripts/install.sh token
   ORIGIN_TRUST=plain ORIGIN_URL=http://host.docker.internal:8090 make install-agent
   ```

`ORIGIN_URL` is the application address. `ORIGIN_TRUST` says how the agents trust it:

| Your application | `ORIGIN_TRUST` | Example |
|---|---|---|
| Plain `http://` on a private address | `plain` | `ORIGIN_TRUST=plain ORIGIN_URL=http://10.0.4.7:8080 make install-agent` |
| `https://` with a publicly trusted certificate | `system` | `ORIGIN_TRUST=system ORIGIN_URL=https://app.example.org make install-agent` |
| `https://` with a certificate of your own authority | `ca` | `ORIGIN_TRUST=ca ORIGIN_CA_FILE=/path/to/your-ca.pem ORIGIN_URL=https://app.internal:8443 make install-agent` |
| `https://` with a certificate issued by the installation root | `installation`, the default | `ORIGIN_URL=https://app.internal:8443 make install-agent` |

With `plain` the agents forward without TLS and only to a private or loopback address. There is no setting that skips the check of an `https` certificate. A combination that does not fit stops the command with a message that names the setting. Both values are stored in the settings file and kept for later runs.

The command prints the addresses:

```
Agent at the edge  https://localhost:7445
NGINX entry        https://localhost:7444
For your own entry 127.0.0.1:7448 and 127.0.0.1:7449 (mutual TLS, files from: sh scripts/install.sh entry-files nginx)
Application        http://host.docker.internal:8090 (trust: plain)
Model decision     enforce, threshold 0.80, fields all
The join token file can be deleted once both agents are listed in the panel: /path/to/wafvox/.local/install/join/token
```

On the page, **Check that traffic arrives** turns green in two parts: **Agents connected: 2 of 2**, then the first request that reached them.

## Your own NGINX or Apache in front

With **Behind NGINX** or **Behind Apache HTTP Server**, your own server keeps its certificate and its place and sends every request of the site through the two agents. It reaches them with a client certificate of the installation over TLS 1.3.

### Export the files your server needs

```
sh scripts/install.sh entry-files nginx
```

For Apache use `apache`. The command writes `client.crt`, `client.key` and `agents-ca.crt` (Apache: `client.pem` and `agents-ca.crt`) into `~/waf-entry/nginx` (or `~/waf-entry/apache`), directory 0700 and files 0600. The files hold a private key and are never written into the repository directory. A third argument names another directory with its full path, for example `sh scripts/install.sh entry-files nginx /srv/handover/nginx`; its parent directory has to exist.

The configuration draft expects the files in `/etc/waf/entry`. Copy them there and delete the copy:

```
sudo install -d -m 0700 /etc/waf/entry
sudo install -m 0600 ~/waf-entry/nginx/* /etc/waf/entry/
rm -r ~/waf-entry/nginx
```

### Build the configuration draft

Under **Build configuration for** your host name, the panel builds the server block for your site. It never connects to your server; you copy the draft yourself.

| Field | Default |
|---|---|
| Agent addresses | `127.0.0.1:7448` and `127.0.0.1:7449` |
| Listen address | empty, every address |
| Listen port | the entry listener port of the site |
| Agent certificate name (NGINX) | `agent` |
| Certificate file | `/etc/waf/entry/tls.crt`, your site certificate |
| Certificate key file | `/etc/waf/entry/tls.key`, its key |
| Agent authority file | `/etc/waf/entry/agents-ca.crt` |
| Client certificate file | NGINX `/etc/waf/entry/client.crt`, Apache `/etc/waf/entry/client.pem` |
| Client key file (NGINX) | `/etc/waf/entry/client.key` |
| Body limit in bytes | 1048576 |
| Connect timeout, read timeout | 1 and 30 seconds |
| Trusted proxy addresses | empty, for clients that connect directly |
| Stream paths | WebSocket and SSE paths, taken from the published policy |

Every path is an absolute path on your server, made of letters, digits, dot, dash, underscore and slash. Set the certificate file and key of your own site, press **Build draft**, then **Copy draft**. The check list under the draft shows what the panel could check and what you check on the server.

### Save, check and reload

NGINX: save the draft as `/etc/nginx/conf.d/entry-<host name>.conf`, then:

```
sudo nginx -t
sudo nginx -s reload
```

The draft uses `http2 on;`, which NGINX understands from version 1.25.1; `nginx -v` shows yours.

Apache HTTP Server: save the draft in a directory your configuration includes, for example `/etc/apache2/sites-enabled` or `/etc/httpd/conf.d`, add a `Listen` line for its port to the main configuration (the draft does not open its port), then:

```
sudo httpd -t
sudo httpd -k graceful
```

Apache needs `mod_ssl` built with OpenSSL 1.1.1 or later, because the hop to the agents is TLS 1.3. The `httpd` that ships with macOS is linked to LibreSSL and does not qualify; the `httpd` of Homebrew does. The Apache configuration that ran the draft on the development machine loaded these modules: `mod_ssl`, `mod_socache_shmcb`, `mod_http2`, `mod_headers`, `mod_reqtimeout`, `mod_remoteip`, `mod_proxy`, `mod_proxy_http`, `mod_proxy_balancer`, `mod_lbmethod_byrequests` and `mod_slotmem_shm`; `httpd -M` lists what yours loads.

## The first endpoint

An endpoint, also called a route, describes one path of your application: method, parameters, types and limits. Step **Create first endpoint** on **Connect a site**:

1. Enter the path, for example `/search`, and choose the method `GET`.
2. Describe the parameters in plain words, or press **Use this example**:

   ```
   Product search. q is required, 1 to 100 characters, no HTML tags. page is an optional integer from 1 to 100.
   ```

3. Press **Check and preview**. The preview shows what was understood, for example `query.q` text, required, 1 to 100 characters, no HTML tags, and `query.page` whole number from 1 to 100.
4. Press **Save to draft**. New routes start in observe mode.

Step **See a sample result** evaluates a sample request against the draft, for example `GET /search?q=example`, without sending anything to your application. Press **Evaluate sample**, then **Publish to agents**. In a Production environment the publication waits for the approval of a second member.

## The protection test

The page **Protection test** sends harmless and hostile values to the published routes of the site through an agent and shows what passed and what was refused. It needs a verified site, a connected agent and at least one published route. Only `GET` and `HEAD` requests reach your application.

Press **Start test**. The result counts the requests per outcome:

| Outcome | Meaning |
|---|---|
| Harmless, let through | A normal value reached the application |
| Harmless, refused | A normal value was refused; the route may be too strict |
| Hostile, refused | An attack was refused |
| Hostile, observed only | The rules would refuse it, but the route is still in observe mode |
| Hostile, let through | Listed first; open the route and tighten its rule |

## Observe then enforce

A route in observe mode lets every request pass and records what its rules would have refused; the overview shows these as **Would block**. Watch the events for a while, then switch the route to enforce:

1. On **Endpoints**, select the routes and press **Set to enforce**. This changes the draft.
2. Under **Versions**, press **Build version**, then **Test** and **Publish**. In a Production environment a second member approves first.
3. When your routes are written, press **Switch learning off**; from then on a path without a route is refused with `ROUTE_UNKNOWN`.

What a client receives from the agents:

| Case | Status | Body |
|---|---|---|
| Allowed | the answer of your application | |
| Security rule refused it | `403` | `{"error":"forbidden","request_id":"req_..."}` |
| A field rule refused it | `400` | `{"error":"invalid_request","code":"PAGE_RANGE","field":"query.page","request_id":"req_..."}` |
| Path without a route, learning off | `403` | `{"error":"forbidden","request_id":"req_..."}`; the event shows `ROUTE_UNKNOWN` |
| Nothing published yet | `503` | `{"error":"unavailable","request_id":"req_..."}` |

The request ID leads to the event on the **Events** page.

## Worked example on one machine

This example protects a small shop application behind your own NGINX, everything on one Mac or Linux machine. It was run on a Mac with Colima.

| Item | Value |
|---|---|
| Application | `tools/sample-app/app.py`, listens on `0.0.0.0:8090` |
| Site | `shop.acme.test` |
| Application address | `http://host.docker.internal:8090` |
| NGINX | its own folder `~/acme-nginx`, listening on `127.0.0.1:10443` |

### 1. Start the sample application

In a second terminal, in the repository directory:

```
python3 tools/sample-app/app.py
```

It answers on `/`, `/health`, `/search?q=`, `/products/{id}` and `POST /login`. Check it:

```
curl http://127.0.0.1:8090/health
```

The answer is `{"status": "ok"}`. Leave the terminal open.

### 2. Install and connect the site

1. `make install`, open the setup link and complete the setup, as above.
2. On **Connect a site** enter: Site name `Acme Shop`, Hostname `shop.acme.test`, Application address `http://host.docker.internal:8090`, How traffic arrives **Behind NGINX**, Entry listener port `10443`, Environment kind `Test`. Press **Add site**.
3. Prove the host name:

   ```
   make install-confirm HOST=shop.acme.test
   ```

   Press **Check again**.
4. Press **Analyse first**.
5. Press **Create join token** and start the agents:

   ```
   sh scripts/install.sh token
   ORIGIN_TRUST=plain ORIGIN_URL=http://host.docker.internal:8090 make install-agent
   ```

   Wait until the page shows **Agents connected: 2 of 2**.

### 3. Prepare NGINX in its own folder

Install NGINX: on macOS `brew install nginx`; on Linux the package of your distribution or of [nginx.org](https://nginx.org/en/linux_packages.html), version 1.25.1 or later. This NGINX runs as your user from its own folder and leaves any other NGINX alone.

```
mkdir -p ~/acme-nginx/conf.d ~/acme-nginx/logs ~/acme-nginx/tls ~/acme-nginx/tmp
cat > ~/acme-nginx/nginx.conf <<EOF
worker_processes 1;
pid $HOME/acme-nginx/nginx.pid;
error_log $HOME/acme-nginx/logs/error.log;

events {
  worker_connections 256;
}

http {
  access_log $HOME/acme-nginx/logs/access.log;
  client_body_temp_path $HOME/acme-nginx/tmp/body;
  proxy_temp_path $HOME/acme-nginx/tmp/proxy;
  fastcgi_temp_path $HOME/acme-nginx/tmp/fastcgi;
  uwsgi_temp_path $HOME/acme-nginx/tmp/uwsgi;
  scgi_temp_path $HOME/acme-nginx/tmp/scgi;
  include $HOME/acme-nginx/conf.d/*.conf;
}
EOF
```

The main configuration keeps its process file, logs and temporary files in the folder and includes every file in `conf.d`.

Create a self-signed certificate for `shop.acme.test`:

```
openssl req -x509 -newkey rsa:2048 -nodes -keyout ~/acme-nginx/tls/site.key -out ~/acme-nginx/tls/site.crt -days 825 -subj "/CN=shop.acme.test" -addext "subjectAltName=DNS:shop.acme.test"
```

Export the entry files straight into the folder, with the full path as third argument:

```
sh scripts/install.sh entry-files nginx "$HOME/acme-nginx/entry"
```

`~/acme-nginx/entry` now holds `client.crt`, `client.key` and `agents-ca.crt`.

### 4. Build and load the draft

`echo $HOME` prints your home directory; below it is written as `<home>`. In the draft form on **Connect a site** set:

| Field | Value |
|---|---|
| Agent addresses | `127.0.0.1:7448`, `127.0.0.1:7449` (filled in) |
| Listen address | `127.0.0.1` |
| Listen port | `10443` |
| Agent certificate name | `agent` |
| Certificate file | `<home>/acme-nginx/tls/site.crt` |
| Certificate key file | `<home>/acme-nginx/tls/site.key` |
| Agent authority file | `<home>/acme-nginx/entry/agents-ca.crt` |
| Client certificate file | `<home>/acme-nginx/entry/client.crt` |
| Client key file | `<home>/acme-nginx/entry/client.key` |

Press **Build draft** and **Copy draft**. Save it as `~/acme-nginx/conf.d/entry-shop.acme.test.conf`; on macOS:

```
pbpaste > ~/acme-nginx/conf.d/entry-shop.acme.test.conf
```

Check the configuration and start NGINX:

```
nginx -t -c ~/acme-nginx/nginx.conf -p ~/acme-nginx/
nginx -c ~/acme-nginx/nginx.conf -p ~/acme-nginx/
```

After a change of the draft, reload with `nginx -s reload -c ~/acme-nginx/nginx.conf -p ~/acme-nginx/`; stop with `nginx -s stop -c ~/acme-nginx/nginx.conf -p ~/acme-nginx/`.

### 5. Send requests

`--resolve` sends the name `shop.acme.test` to `127.0.0.1` without a DNS record, and `--cacert` trusts the self-signed certificate:

```
curl --cacert ~/acme-nginx/tls/site.crt --resolve shop.acme.test:10443:127.0.0.1 "https://shop.acme.test:10443/search?q=shoes"
```

The answer comes from the application: `{"query": "shoes", "results": [{"id": 1, "name": "Trail shoes"}]}`. On the page, **Check that traffic arrives** turns green.

For the next requests, a short helper that also prints the status:

```
shop() { curl -s -w ' %{http_code}\n' --cacert ~/acme-nginx/tls/site.crt --resolve shop.acme.test:10443:127.0.0.1 "https://shop.acme.test:10443$1"; }
shop '/search?q=shoes'
```

### 6. Write the endpoint and publish it

On **Connect a site**, step **Create first endpoint**: path `/search`, method `GET`, **Use this example**, **Check and preview**, **Save to draft**. Then **Evaluate sample** and **Publish to agents**. The route is now published in observe mode.

### 7. Hostile requests in observe and in enforce mode

Send these in observe mode, then switch the route to enforce as in [Observe then enforce](#observe-then-enforce) and send them again:

```
shop '/search?q=shoes'
shop '/search?q=%3Cscript%3Ealert(1)%3C/script%3E'
shop '/search?q=%27%20OR%20%271%27%3D%271%27%20--'
shop '/search?q=..%2F..%2F..%2Fetc%2Fpasswd'
shop '/search?q=%3Bcat%20%2Fetc%2Fpasswd'
shop '/search?q=shoes&page=abc'
shop '/search?q=shoes&page=500'
shop '/search?q=shoes&debug=1'
shop '/products/1'
```

| Request | Observe | Enforce |
|---|---|---|
| `q=shoes` | 200 | 200 |
| `q=<script>alert(1)</script>` | 200, recorded as would block | 403 `forbidden` |
| `q=' OR '1'='1' --` | 200, recorded | 403 `forbidden` |
| `q=../../../etc/passwd` | 200, recorded | 403 `forbidden` |
| `q=;cat /etc/passwd` | 200, recorded | 403 `forbidden` |
| `page=abc` | 200, recorded | 400 `invalid_request`, code `PAGE_TYPE` |
| `page=500` | 200, recorded | 400 `invalid_request`, code `PAGE_RANGE` |
| `debug=1`, a parameter the route does not know | 200, recorded | 400 `invalid_request`, code `QUERY_UNEXPECTED` |
| `/products/1`, no route | 200 while learning is on | 403 `forbidden`, `ROUTE_UNKNOWN`, once learning is off |

In observe mode every request reaches the application; the **Events** page and the **Would block** figure of the overview show what enforce would refuse. In enforce mode the refused requests never reach the application, which its terminal shows: only the allowed requests are printed there. Run the **Protection test** in both modes as well: hostile values move from **Hostile, observed only** to **Hostile, refused**.

## Connect an AI provider

A model can check requests in addition to the local rules, help write endpoint rules and review samples. Nothing leaves the installation until you connect a provider and start it. On the page **AI review**, an owner or admin sets it up:

1. Under **Provider connection** choose the built-in service and press **Set key** to store its API key, or set up an endpoint that speaks the OpenAI chat completions protocol with **Set up endpoint**: its address (https, the base before `/chat/completions`), the review model, optionally a policy draft model, the input and output price in USD per million tokens (0 for a self-hosted model) and the key, if it needs one. Keys are stored encrypted and never shown again.
2. The block **Start using** the provider asks for the **Monthly cap** in USD and the consents, then **Start**. A cap of 0 stops every call; the cap counts what the calls cost at the provider.

From then on the agents of `make install-agent` ask the model about every request that passes the local rules and has at least one string parameter the model can judge (decision K-152 in [decisions.md](decisions.md)). A score at or above the threshold refuses the request with `MODEL_CONTRADICTION` on a route in enforce mode; on a route in observe mode it is only recorded. When the model cannot answer, the local decision stands. Every value is sent in pieces of at most 512 characters, and each piece is one call booked against the monthly cap.

What the model sees: the method and route, the purpose of each field, and the value of each string parameter in the path, query or body, masked first: credentials, tokens, keys, cookies, e-mail and IP addresses and long digit runs are replaced by placeholders. Headers and fields with sensitive names, such as password, token or card, are never sent. Details: [model-decision.md](model-decision.md) and [ai-review.md](ai-review.md).

A model inside your own network needs its `host:port` in `CONTROL_AI_ENDPOINT_ALLOW` in the settings file, followed by `make install`.

## Model settings of the agents

`make install-agent` starts both agents with the model decision mode. Three settings change it; a value given on the command line is stored in the settings file and kept for later runs.

| Setting | Default | Values |
|---|---|---|
| `MODEL_DECISION` | `enforce` | `enforce` refuses what the model judges a contradiction, `observe` only records the answer, `off` never asks |
| `MODEL_DECISION_THRESHOLD` | `0.80` | the score from which a request is refused, 0.50 to 0.99 |
| `MODEL_DECISION_FIELDS` | `all` | `all` asks about every string parameter that can be judged, `offered` only about fields the policy offers for review |

```
MODEL_DECISION=observe make install-agent
MODEL_DECISION_THRESHOLD=0.90 make install-agent
MODEL_DECISION_FIELDS=offered make install-agent
MODEL_DECISION=off make install-agent
```

An invalid value stops the command before any container is touched. Until a provider is started in the panel, the agents do not ask and the local rules decide alone.

## Everyday pages

| Page | What it shows |
|---|---|
| Overview | Traffic, refusals, would-block counts and latency for the selected environment |
| Analytics | Traffic and refusals over time with breakdowns, each figure linked to its events |
| Endpoints | Routes, their mode, learning mode, versions and rollout |
| Protection test | The test described above |
| Events | Recorded decisions with reason, route, field and request ID; request values are never shown |
| Sessions | History of one session alias |
| WAF actions | Restrictions with target, state and time left |
| Alerts | Open alerts, rules, webhooks and the delivery log |
| Integrations | Agents, firewall connections and tasks of the site |
| AI review | Provider connection, monthly cap and consents |
| Recommendations | Suggestions from reviewed samples; approving one only edits the draft |
| Usage | Requests counted for the organization |
| Team | Members, roles and invitations |
| Settings | Retention, alerts, support access and audit trail |

## Commands

| Command | Result |
|---|---|
| `make preflight` | Checks the prerequisites |
| `make install` | Prepares and starts the installation and prints the setup link; safe to repeat |
| `make install-admin` | Prints a new setup link while no administrator exists |
| `make install-confirm HOST=<host name>` | Confirms a site whose host name has no public DNS record |
| `sh scripts/install.sh token` | Stores a join token for the agents without showing it |
| `make install-agent` | Starts the two agents and the bundled NGINX entry |
| `sh scripts/install.sh entry-files nginx` | Writes the files your own NGINX or Apache needs (`apache` for Apache) |
| `make install-status` | Lists the services and their state |
| `make install-mail` | Prints the newest stored messages with their delivery state and links |
| `make install-stop` | Stops the services and keeps all data |
| `make install-remove` | Asks for the project name, then deletes the installation with its data |
| `sh scripts/install.sh env` | Only creates the settings file, to edit it before the first start |
| `sh scripts/install.sh config` | Shows the Compose configuration of the installation |

`make demo` starts a separate sample installation with a sample shop, for a first look; it uses its own project and ports and is described in [installation.md](installation.md).

## Mail

Every message the installation writes, a password reset, an invitation or an alert, is stored in its database. Without a mail server it is only stored; with one it is also sent.

### Connect a mail server

An owner or admin opens **Settings**, **Mail** and enters the server of the organization:

| Field | What to enter |
|---|---|
| Host | Host name or IP address of the mail server |
| Port | 25, 465, 587 or 2525 |
| Security | STARTTLS (the server must offer it), TLS (implicit, usually port 465) or None |
| Username and password | The sign-in at the mail server; leave both empty when it needs none |
| From address and from name | The sender every message shows |

The certificate of the server is always checked against the system roots and the host name; there is no way to skip it. None (no encryption) is accepted only for a server on a private address, such as a relay in the same network. Loopback, link-local and cloud metadata addresses are refused. Storing a password needs a sign-in within the last 10 minutes, as does keeping a stored password while host, port, security or username change. The password is stored encrypted and is never shown again; leave the field empty to keep it.

**Send test mail** sends one message to your own address and shows the result at once. The page also shows the last delivery and how many messages are waiting.

Which server sends what:

- An invitation or an alert mail goes through the server of its organization.
- A password reset goes through the server of the oldest organization of the account that has one.
- A message without a server stays stored and is not sent later, also not when a server is added afterwards.

A message that cannot be delivered is tried up to five times, after 1, 5, 15 and 60 minutes; then it is marked failed. Removing the server keeps its waiting messages stored.

### Example: Gmail

| Field | Value |
|---|---|
| Host | `smtp.gmail.com` |
| Port | 587 |
| Security | STARTTLS |
| Username | Your Gmail address |
| Password | An app password of the Google account, not its normal password: turn on 2-Step Verification, then create one at `https://myaccount.google.com/apppasswords` |
| From address | The same Gmail address; Gmail sends from the signed-in account |
| From name | Any name, for example `wafvox` |

Port 465 with TLS works the same way. Many cloud and home networks block outgoing port 25, so prefer 587 or 465 for any provider.

The sign-in uses the PLAIN method after the connection is encrypted. A server that accepts only other methods, such as LOGIN or an OAuth sign-in, answers with "Username or password rejected"; use a server or an SMTP relay service that accepts a username and password.

### When a message is not delivered

**Send test mail** and the status line on **Settings**, **Mail** show the reason in short:

| Reason | What to check |
|---|---|
| Cannot connect to the server | Host and port; the control plane needs outgoing access to that port |
| Server host name does not resolve | The host name; it must resolve from the control plane |
| Server address is not allowed | The host points to a loopback, link-local or metadata address, or None was chosen for a public address |
| TLS or certificate check failed | The server's certificate must be valid for the host name and issued by a public authority; a self-signed certificate is refused |
| Server does not offer STARTTLS | Choose TLS on port 465, or a server that offers STARTTLS |
| Server offers no supported sign-in method | The server announced no sign-in; leave username and password empty if it needs none |
| Username or password rejected | Username, password (for Gmail an app password), or a server that does not accept the PLAIN method |
| Server refused the from address | The from address must belong to the signed-in account |
| Server refused the recipient or the message | The provider's own rules or limits; its log tells more |
| Server did not answer in time | The server or the network is slow; the message is tried again |
| Stored password cannot be opened | Enter the password again and save |

### Read stored messages

```
make install-mail
```

```
Every message is kept in the database. Without a mail server under Settings, Mail, the installation sends no e-mail. Newest first, at most 10:

2026-12-21 14:12:44 UTC  reset  owner@example.com  stored
  https://localhost:7442/reset-password?token=...
```

Each message shows its time, kind, recipient and state (`stored`, `queued`, `sent` or `failed`), and the links in it. The command only reads. Open the link yourself or pass it to the person it is for; it is as private as a password.

## Upgrade remove and start over

### Upgrade

```
git pull
make install
make install-agent
```

`make install` builds the new images, applies new database migrations and restarts the control plane, the worker and the panel; data, secrets and accounts stay. `make install-agent` restarts the agents with the new image and the stored settings. It needs a join token file: if you deleted it, create a new token on **Connect a site** and store it with `sh scripts/install.sh token` first. Migrations only move forward, and the backup and rollback scripts of the repository do not cover this installation yet ([installation.md](installation.md), "What is not covered").

### Stop and start

`make install-stop` stops every service and keeps the data; `make install` starts it again.

### Remove and start over

```
make install-remove
```

It asks for the project name, `wafvox`, and then deletes the services, the database, the secrets, the certificates and the agent identities. The settings file and the folder `.local/install/` stay; delete them for a completely fresh start:

```
rm -r .local/install
make install
```

A new installation has a new root certificate and new entry files: trust the new `.local/install/pki/ca.crt` and export the entry files for your NGINX or Apache again.

## Where data and secrets live

| Item | Place |
|---|---|
| Settings | `.local/install/install.env`, mode 0600 |
| Public root certificate | `.local/install/pki/ca.crt` |
| Join token | `.local/install/join/token`, until you delete it |
| Authority of your application for `ORIGIN_TRUST=ca` | `.local/install/origin-ca/ca.crt` |
| Secrets: keys, certificates, database passwords, the policy signing key | the Docker volume `wafvox_secrets`; each service reads only its own part |
| Database | the Docker volume `wafvox_pgdata` |
| State store, control plane state, worker vault | the Docker volumes `wafvox_redisdata`, `wafvox_controlstate`, `wafvox_workervault` |
| Agent identities and the last verified policy | the Docker volumes `wafvox_agentstate` and `wafvox_agentstate2` |
| AI provider keys | encrypted in the database |
| Entry files for your server | wherever you exported them, for example `/etc/waf/entry` |

No secret is passed to a service in an environment variable. `.local/` is ignored by git.

## Ports and network access

Every port is published on `127.0.0.1` only, so nothing is reachable from another machine:

| Port | Service | Content |
|---|---|---|
| 7442 | web | panel |
| 7443 | control | control plane API and `/healthz` |
| 7444 | nginx | bundled NGINX entry, after `make install-agent` |
| 7445 | agent | first agent at the edge, after `make install-agent` |
| 7447 | worker | list feed for firewalls that fetch a list |
| 7448 | agent | listener for your own NGINX or Apache, mutual TLS |
| 7449 | agent2 | the same listener of the second agent |

The ports are set in the settings file (`WEB_PORT`, `CONTROL_PORT`, `ENTRY_PORT`, `GATEWAY_PORT`, `FEED_PORT`, `AGENT_PROXY_PORT`, `AGENT2_PROXY_PORT`) and take effect with `make install`.

To use the panel of a server from your own computer, the safe way is an SSH tunnel; the panel then keeps its address `https://localhost:7442`:

```
ssh -L 7442:127.0.0.1:7442 you@your-server
```

To serve the panel under its own name, put your own reverse proxy with a certificate for that name in front of `127.0.0.1:7442`, set `PANEL_PUBLIC_URL` (and `CONTROL_PUBLIC_URL` if you also publish the API) in the settings file to the address people use, and run `make install`. The certificates of the installation cover only `localhost`. Do not set `PUBLISH_ADDRESS` to a public address: it publishes every port above, the control plane and the feed included. For an NGINX or Apache on another machine, `ENTRY_PUBLISH_ADDRESS` publishes only the two agent listeners on an address that machine reaches, followed by `make install-agent`.

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| The setup link says the code is wrong, used or older than 30 minutes | Run `make install-admin` for a new link. When an administrator exists it prints that no link was generated; sign in instead |
| A `MISSING:` line from `make preflight` | Install or start what it names; on macOS start Colima with `colima start` |
| `docker compose` is not found on macOS | Link the plugin as in [Prerequisites](#prerequisites) |
| `make install-agent` says there is no join token | Create a token on **Connect a site** and store it with `sh scripts/install.sh token` |
| `503` with `{"error":"unavailable"}` | Nothing is published yet: press **Analyse first** or **Protect now**. From your own NGINX or Apache it also means no agent answered; `make install-status` shows whether `agent` and `agent2` run |
| `421` with `misdirected_request` | The agents have no published policy for this host name yet |
| `403` and the event shows `ROUTE_UNKNOWN` | The path has no route and learning is off: add the endpoint, take it from the route suggestions on **Connect a site**, or switch learning on |
| `502` with `bad_gateway` | The agents cannot reach your application. One that listens only on `127.0.0.1` is not reachable from the containers; let it listen on `0.0.0.0` and use `host.docker.internal` |
| Apache: `SSLProtocol: Illegal protocol 'TLSv1.3'` at `httpd -t` | `mod_ssl` without TLS 1.3, such as the `httpd` of macOS. Use an Apache with OpenSSL 1.1.1 or later, for example the one of Homebrew |
| NGINX: unknown directive `http2` at `nginx -t` | NGINX older than 1.25.1; install a newer one |
| `nginx -t` or `httpd -t` cannot load a certificate or key | A path in the draft does not match where the files are. Fix the field, press **Build draft** again and save the new draft |
| A forgotten password | On the sign-in page press **Forgot password?** and **Send reset link**. With a mail server the link arrives by e-mail, otherwise `make install-mail` shows it; it works once within one hour |
| A message did not arrive | **Settings**, **Mail** shows the last delivery and its reason; **Send test mail** tries the server at once. `make install-mail` shows the state of each message |

## Accounts

An installation started with `make install` has no public sign-up: the first administrator is created with the setup link, and everyone else joins through an invitation from **Team**. `CONTROL_SIGNUP` stays at its default `closed`; see [configuration.md](configuration.md).

1. On **Team**, an owner or admin presses **Invite member**, enters the e-mail address and the role, and presses **Send invitation**.
2. With a mail server under **Settings**, **Mail** the invitation is mailed; without one it is only stored and `make install-mail` shows it with its link. The link is valid for 7 days and works once.
3. Give the link to the person. Opening it, they create their account for that address and join the organization, or sign in if they already have one.

Roles and their permissions are described in [accounts.md](accounts.md).

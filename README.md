# C Middleware WAF (Web Application Firewall)

## Overview

This project provides a **configurable middleware WAF** implemented in **C**. It is designed to be loaded as a **DLL** and callable from any web server.

Unlike traditional WAFs that block requests immediately, this middleware **returns a risk score** for each HTTP request. The calling application decides how to handle requests based on the score: normal processing, additional security measures, or request short-circuiting.

This approach ensures **flexibility**, **customizable security policies**, and **minimal impact on legitimate traffic**.

---

## Features

* **Middleware in C** exported as a DLL.
* Analyses HTTP requests: IP, method, path, host, headers, body, and query string.
* **Returns a risk score** instead of blocking directly.
* Fully configurable via a simple `rules.conf` file.
* Lightweight and portable to any web server.

---

## API

The DLL exposes three main functions:

### 1. `waf_init`

```c
int waf_init(const char* config_file);
```

* **Description:** Initialize the WAF using a configuration file.
* **Parameters:**

  * `config_file` – path to the rules configuration file.
* **Returns:** `1` on success or `0` on error.

---

### 2. `waf_inspect`

```c
int waf_inspect(
    const char* src_ip,
    const char* method,
    const char* path,
    const char* host,
    const char** headers,
    size_t headers_count,
    const char* body,
    const char* query
);
```

* **Description:** Inspect an HTTP request and return a risk score.
* **Parameters:**

  * `src_ip` – client IP address.
  * `method` – HTTP method (GET, POST, etc.).
  * `path` – requested path.
  * `host` – host header.
  * `headers` – array of HTTP headers.
  * `headers_count` – number of headers.
  * `body` – request body.
  * `query` – query string.
* **Returns:** Integer risk score.

---

### 3. `waf_cleanup`

```c
void waf_cleanup(void);
```

* **Description:** Release all resources allocated by the WAF.
* **Recommended usage:** Call before application shutdown or when reloading configuration.

---

## Rules Configuration (`rules.conf`)

The WAF uses a **simple text-based rules file**. Each rule consists of one or more of the following fields:

* `SCORE` – numeric risk score for matching requests.
* `SRC` – source IP address or CIDR range.
* `HOST` – host header regex pattern.
* `PATH` – request path regex pattern.
* `HEADERS` – header regex pattern.
* `CONTENT` – body/content regex pattern.

### Example (`rules.conf`):

```text
# Whitelist localhost
SCORE=0;
SRC=127.0.0.0/24;

# Detect HTML, CSS, JS files
SCORE=0;
PATH=\.html?$;
SCORE=0;
PATH=\.css$;

# Block /admin for public networks
SCORE=20;
PATH=^/admin;

# Block suspicious User-Agent
SCORE=15;
HEADERS=User-Agent:.*sqlmap;

# Block basic SQL injection patterns
SCORE=15;
CONTENT=union.*select;
CONTENT=select.*from;
```

> The WAF returns the score **of the first rule that matches**.

---

## Example Usage

```c
#include "waf.h"

int main() {
    if (!waf_init("rules.conf")) {
        return 1;
    }

    const char* headers[] = { "User-Agent: curl/7.85.0", "Accept: */*" };
    int score = waf_inspect(
        "192.168.1.100",
        "GET",
        "/admin",
        "example.com",
        headers,
        2,
        "",
        ""
    );

    if (score > 50) {
        // Take security action
    }

    waf_cleanup();
    return 0;
}
```

---

## Advantages

* **Flexible** – the application decides the action based on score.
* **Portable** – DLL usable with any web server.
* **Extensible** – add new rules or detection patterns easily.

---

## License

MIT License.

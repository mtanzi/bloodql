// A client for HashiCorp Vault that only reads. The person signs in with the Vault CLI, which leaves a token in a file.
// A token helper, the program that `~/.vault` can name to keep tokens elsewhere, is not supported yet and is never run.
// Neither the token nor a password that was read ever goes into a message, a log, an argument or a file.
#include "vault.h"
#include "begin.h"
#include "pack.h"
#include "read.h"
#include "web.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// An answer with a login is a few hundred bytes, and a token is about a hundred.
enum { MOST_ANSWER = 64 * 1024, MOST_TOKEN = 8 * 1024, MOST_VALUE = 4 * 1024 };
// Every read from the server has its own limit of ten seconds. This one is for all of it, so a server that says a little
// now and then cannot hold anything up.
enum { MOST_SECONDS = 20 };

static void wipe(void *p, size_t n) {
    for (volatile char *c = p; n--; c++) *c = 0;
}

static void wipe_buf(Buf *b) {
    if (b->data) wipe(b->data, b->cap);
    free(b->data);
    *b = (Buf){ 0 };
}

static void fail(Result *r, const char *code, const char *message) {
    bool away = !strcmp(code, "vault-unreachable") || !strcmp(code, "vault-certificate");
    result_fail(r, away ? BQL_LOST : BQL_ERROR, message);
    free(r->code);
    r->code = copy_text(code);
}

void vault_forget(VaultLogin *login) {
    secret_wipe(login->user);
    secret_wipe(login->password);
    *login = (VaultLogin){ 0 };
}

// Where to ask, after what the connection leaves open is filled in.

typedef struct {
    const char *agent_address, *address, *namespace_, *cacert, *home;
} VaultEnv;

typedef struct {
    char *address, *namespace_, *cacert, *token_file;
} VaultWhere;

static const char *either(const char *first, const char *second) {
    return first && *first ? first : second ? second : "";
}

static char *joined(const char *a, const char *b) {
    Buf out = { 0 };
    web_say(&out, a);
    web_say(&out, b);
    return out.data;
}

// The same order as the `vault` program. Its CA file and default token file have no setting in a connection.
static void settle(const VaultAsk *ask, const VaultEnv *env, VaultWhere *where) {
    where->address = copy_text(either(ask->address, either(env->agent_address, env->address)));
    where->namespace_ = copy_text(either(ask->namespace_, env->namespace_));
    where->cacert = copy_text(either(env->cacert, ""));
    const char *file = either(ask->token_file, ""), *home = either(env->home, "");
    if (!*file) where->token_file = *home ? joined(home, "/.vault-token") : copy_text("");
    else if (*home && !strncmp(file, "~/", 2)) where->token_file = joined(home, file + 1);
    else where->token_file = copy_text(file);
}

static void settled_free(VaultWhere *w) {
    free(w->address);
    free(w->namespace_);
    free(w->cacert);
    free(w->token_file);
}

static bool sendable(const char *text) {
    for (const char *p = text; *p; p++) if ((unsigned char)*p < 0x20 || *p == 0x7f) return false;
    return true;
}

// Reads the token into `out`, without the blanks around it. Null when it did, and otherwise what is wrong with the file.
static const char *read_token(const char *file, char *out, size_t room) {
    // Without waiting, so that a pipe cannot hold anything up.
    int fd = open(file, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? "There is no Vault token in %s. Sign in with vault login first."
        : "The Vault token file %s could not be read. Check who may read it.";
    struct stat about;
    size_t n = 0;
    ssize_t got = -1;
    if (fstat(fd, &about) == 0 && S_ISREG(about.st_mode)) {
        while (n < room && (got = read(fd, out + n, room - n)) > 0) n += (size_t)got;
    }
    close(fd);
    if (got < 0 || n == room) return "The file %s does not hold a Vault token. Sign in with vault login again.";
    out[n] = 0;
    size_t from = 0;
    while (n && strchr(" \t\r\n", out[n - 1])) out[--n] = 0;
    while (from < n && strchr(" \t\r\n", out[from])) from++;
    memmove(out, out + from, n - from + 1);
    n -= from;
    if (!n) return "The Vault token file %s is empty. Sign in with vault login again.";
    // Anything else could add a header of its own.
    for (size_t i = 0; i < n; i++) if ((unsigned char)out[i] <= ' ' || out[i] == 0x7f) return "The file %s does not hold a Vault token. Sign in with vault login again.";
    return NULL;
}

// The address of one secret. False when the path cannot be one.
static bool secret_url(Buf *url, const char *address, const char *path) {
    size_t n = strlen(address);
    while (n && address[n - 1] == '/') n--;
    web_push(url, address, n);
    web_say(url, "/v1");
    while (*path == '/') path++;
    size_t len = strlen(path);
    while (len && path[len - 1] == '/') len--;
    if (!len) return false;
    for (size_t at = 0; at < len;) {
        size_t part = 0;
        while (at + part < len && path[at + part] != '/') part++;
        // Such a part would lead somewhere else than the path says.
        if (!part || (part <= 2 && !strncmp(path + at, "..", part))) return false;
        web_say(url, "/");
        for (size_t i = 0; i < part; i++) {
            unsigned char c = (unsigned char)path[at + i];
            if (c < 0x20 || c == 0x7f) return false;
            char one[4];
            bool plain = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strchr("-_.~", c);
            if (plain) web_push(url, (const char *)&c, 1);
            else { snprintf(one, sizeof one, "%%%02X", c); web_say(url, one); }
        }
        at += part + 1;
    }
    return true;
}

// The answer. All of it was checked to be JSON before anything is looked up in it.

static const char *blank(const char *p, const char *end) {
    while (p < end && strchr(" \t\r\n", *p) && *p) p++;
    return p;
}

// Where the value of a name begins in the object at `p`, or null.
static const char *member(const char *p, const char *end, const char *name) {
    if (!p) return NULL;
    p = blank(p, end);
    if (p >= end || *p != '{') return NULL;
    for (p = blank(p + 1, end); p < end && *p == '"';) {
        const char *stop = json_over(p, end, 0);
        Buf key = { 0 };
        json_plain(&key, p + 1, (size_t)(stop - p) - 2);
        bool same = key.len == strlen(name) && !memcmp(key.data, name, key.len);
        free(key.data);
        p = blank(blank(stop, end) + 1, end);
        if (same) return p;
        p = blank(json_over(p, end, 0), end);
        if (p < end && *p == ',') p = blank(p + 1, end);
    }
    return NULL;
}

// The text at `p` as a copy, or null when there is none, when it is empty or when it cannot be a name or a password.
static char *text_at(const char *p, const char *end) {
    if (!p || p >= end || *p != '"') return NULL;
    const char *stop = json_over(p, end, 0);
    Buf b = { 0 };
    json_plain(&b, p + 1, (size_t)(stop - p) - 2);
    char *out = b.len && b.len <= MOST_VALUE && !memchr(b.data, 0, b.len) ? copy_bytes((const uint8_t *)b.data, b.len) : NULL;
    wipe_buf(&b);
    return out;
}

// What an answer with this status means. Null when it gave a login, and otherwise the name of the failure. `body` has a
// zero byte after its end.
//
// The keys `username` and `password` are what Vault's database engine answers with, for dynamic and static roles. A KV
// version 2 secret has to use the same two keys, and its values are one level further down, in `data.data`.
static const char *understand(int code, int kind, const char *body, size_t len, VaultLogin *login) {
    if (len > MOST_ANSWER) return "vault-answer";
    // Vault says `invalid token` for one that is wrong, expired or revoked, and only `permission denied` for a policy.
    if (code == 401) return "vault-token";
    if (code == 403) return strstr(body, "invalid token") || strstr(body, "bad token") ? "vault-token" : "vault-denied";
    if (code == 404) return "vault-path";
    if (code == 400 && strstr(body, "unknown role")) return "vault-path";
    if (code != 200 || !is_json(body, len)) return "vault-answer";
    const char *end = body + len, *data = member(body, end, "data");
    if (!data || *data != '{') return "vault-answer";
    if (kind == VAULT_KV) {
        data = member(data, end, "data");
        if (!data) return "vault-answer";
        if (*data != '{') return "vault-no-login";
    }
    login->user = text_at(member(data, end, "username"), end);
    login->password = text_at(member(data, end, "password"), end);
    if (login->user && login->password) return NULL;
    vault_forget(login);
    return "vault-no-login";
}

static void explain(Result *r, const char *name, int code, const char *host, const char *path) {
    char why[700];
    if (!strcmp(name, "vault-token")) snprintf(why, sizeof why, "Vault did not accept the token, which may have expired. Sign in with vault login again.");
    else if (!strcmp(name, "vault-path")) snprintf(why, sizeof why, "Vault has nothing at %.200s. Check the secret path and its type.", path);
    else if (!strcmp(name, "vault-denied")) snprintf(why, sizeof why, "Vault does not let this token read %.200s. Ask for a policy that allows it.", path);
    else if (!strcmp(name, "vault-no-login")) snprintf(why, sizeof why, "The secret at %.200s has no username and password. Check the secret path and its type.", path);
    else snprintf(why, sizeof why, "The answer of Vault at %.255s was not understood, with status %d. Check the address, the type of the secret and that Vault is unsealed.", host, code);
    fail(r, name, why);
}

// The work runs on a thread of its own. Looking up a name can take any time, and a server can send a byte now and then,
// so the caller stops waiting after `MOST_SECONDS` and the thread clears up behind itself.

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t done;
    bool over, left;
    char *url, *ca, *path, *headers;
    // Its path points into `url`.
    Address at;
    int kind;
    VaultLogin login;
    Result *said;
} Job;

static void job_free(Job *j) {
    vault_forget(&j->login);
    secret_wipe(j->headers);
    free(j->url);
    free(j->ca);
    free(j->path);
    result_drop(j->said);
    pthread_mutex_destroy(&j->lock);
    pthread_cond_destroy(&j->done);
    free(j);
}

static void talk(Job *j) {
    // A session of its own, without a tunnel or a proxy.
    Session own = { .ssh = "" };
    pthread_mutex_init(&own.lock, NULL);
    Web web = { 0 };
    Result *why = result_new();
    char text[900], *body = NULL;
    const char *host = j->at.host;
    if (!web_reach_trusting(&web.wire, &own, host, j->at.port, j->at.tls, *j->ca ? j->ca : "system", why)) {
        if (why->code && !strcmp(why->code, "certificate")) {
            snprintf(text, sizeof text, "The certificate of Vault at %.255s is not trusted or is for another name. Set VAULT_CACERT to the file of its CA, and check the address.", host);
            fail(j->said, "vault-certificate", text);
        } else {
            snprintf(text, sizeof text, "Could not reach Vault at %.255s. %.400s Check the address and that Vault runs.", host, why->error ? why->error : "");
            fail(j->said, "vault-unreachable", text);
        }
        goto out;
    }
    if (!web_ask(&web, &j->at, j->headers, NULL)) {
        snprintf(text, sizeof text, "Vault at %.255s did not answer. Check the address and that Vault runs.", host);
        fail(j->said, "vault-unreachable", text);
    } else {
        // All the room at once, so no copy of the password stays behind while it grows. One byte more tells a long one.
        body = calloc(1, MOST_ANSWER + 2);
        if (!body) abort();
        size_t n = 0, got;
        while (n <= MOST_ANSWER && (got = web_some(&web, body + n, MOST_ANSWER + 1 - n)) > 0) n += got;
        // A status without a login in it speaks for itself. One that was cut off is not JSON.
        const char *name = understand(web.code, j->kind, body, n, &j->login);
        if (name) explain(j->said, name, web.code, host, j->path);
        wipe(body, MOST_ANSWER + 2);
    }
    wire_forget(&web.wire);
    wire_close(&web.wire);
out:
    free(body);
    result_drop(why);
    free(own.target);
    free(own.papers);
    pthread_mutex_destroy(&own.lock);
}

static void *job_main(void *arg) {
    Job *j = arg;
    talk(j);
    pthread_mutex_lock(&j->lock);
    j->over = true;
    bool left = j->left;
    pthread_cond_signal(&j->done);
    pthread_mutex_unlock(&j->lock);
    if (left) job_free(j);
    return NULL;
}

static bool stopped(Session *s) {
    if (!s) return false;
    pthread_mutex_lock(&s->lock);
    bool yes = s->cancelled || s->closing;
    pthread_mutex_unlock(&s->lock);
    return yes;
}

// Takes over the job, and fills `login` or `r` from it.
static void wait_for_job(Session *s, Job *j, VaultLogin *login, Result *r) {
    pthread_t thread;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 512u << 10);
    bool started = pthread_create(&thread, &attr, job_main, j) == 0;
    pthread_attr_destroy(&attr);
    if (!started) {
        fail(r, "vault-unreachable", "Could not start to ask Vault. Try again.");
        job_free(j);
        return;
    }
    pthread_mutex_lock(&j->lock);
    for (int tenths = 0; !j->over && tenths < MOST_SECONDS * 10 && !stopped(s); tenths++) {
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_nsec += 100 * 1000 * 1000;
        if (until.tv_nsec >= 1000000000) { until.tv_sec++; until.tv_nsec -= 1000000000; }
        pthread_cond_timedwait(&j->done, &j->lock, &until);
    }
    if (!j->over) {
        j->left = true;
        pthread_mutex_unlock(&j->lock);
        fail(r, "vault-unreachable", "Vault took too long to answer. Check the address and that Vault runs.");
        return;
    }
    pthread_mutex_unlock(&j->lock);
    if (j->said->error) fail(r, j->said->code, j->said->error);
    else { *login = j->login; j->login = (VaultLogin){ 0 }; }
    job_free(j);
}

bool vault_login(Session *s, const VaultAsk *ask, VaultLogin *login, Result *r) {
    *login = (VaultLogin){ 0 };
    VaultEnv env = { getenv("VAULT_AGENT_ADDR"), getenv("VAULT_ADDR"), getenv("VAULT_NAMESPACE"), getenv("VAULT_CACERT"), getenv("HOME") };
    VaultWhere where;
    settle(ask, &env, &where);
    Job *j = calloc(1, sizeof *j);
    if (!j) abort();
    pthread_mutex_init(&j->lock, NULL);
    pthread_cond_init(&j->done, NULL);
    j->said = result_new();
    j->kind = ask->kind;
    j->path = copy_text(ask->path);
    j->ca = copy_text(where.cacert);
    Buf url = { 0 }, headers = { 0 };
    char *token = calloc(1, MOST_TOKEN);
    if (!token) abort();
    bool path = secret_url(&url, where.address, ask->path);
    j->url = url.data;
    const char *wrong;
    char text[900];
    if (!*where.address) fail(r, "vault-address", "There is no address for Vault. Write one in the connection or set VAULT_ADDR.");
    else if (!path) fail(r, "vault-path", "The secret path could not be read. Write it like database/creds/shop.");
    // A question mark or a number sign would cut the path off.
    else if (strpbrk(where.address, "?#") || !web_address(j->url, &j->at)) fail(r, "vault-address", "The address of Vault could not be read. Write it like https://vault.example.com:8200.");
    // Anyone on the way could read the token and the password.
    else if (!j->at.tls && !web_here(j->at.host)) fail(r, "vault-address", "The address of Vault has to start with https://, except on this computer.");
    else if (!sendable(where.namespace_)) fail(r, "vault-address", "The Vault namespace has a sign in it that cannot be sent. Check it.");
    else if (*where.cacert && access(where.cacert, R_OK) != 0) fail(r, "vault-certificate", "The CA file in VAULT_CACERT could not be read. Check the path.");
    else if (!*where.token_file) fail(r, "vault-token-file", "There is no home folder to find the Vault token in. Name the token file in the connection.");
    else if ((wrong = read_token(where.token_file, token, MOST_TOKEN))) {
        snprintf(text, sizeof text, wrong, where.token_file);
        fail(r, "vault-token-file", text);
    } else {
        web_say(&headers, "X-Vault-Request: true\r\nX-Vault-Token: ");
        web_say(&headers, token);
        web_say(&headers, "\r\n");
        if (*where.namespace_) {
            web_say(&headers, "X-Vault-Namespace: ");
            web_say(&headers, where.namespace_);
            web_say(&headers, "\r\n");
        }
        j->headers = headers.data;
    }
    wipe(token, MOST_TOKEN);
    free(token);
    settled_free(&where);
    // The thread owns the job from here on.
    if (j->headers) wait_for_job(s, j, login, r);
    else job_free(j);
    return login->user != NULL;
}

// The engine, for asking from a session. The statement is the path, and its values are the address, the namespace, the
// token file and the number of the kind. The answer is one row with the user and the password.

static bool vault_open(Session *s, Result *r) {
    (void)r;
    s->conn = s;
    return true;
}

static void vault_run(Session *s, Request *q, Result *r) {
    const Statement *st = &q->list[0];
    if (st->params != 4 || !st->values[0] || !st->values[1] || !st->values[2] || !st->values[3]) { fail(r, "vault-answer", "The question for Vault was not complete."); return; }
    VaultAsk ask = { .address = st->values[0], .namespace_ = st->values[1], .token_file = st->values[2], .path = st->sql, .kind = atoi(st->values[3]) };
    VaultLogin login;
    if (!vault_login(s, &ask, &login, r)) return;
    r->secret = true;
    result_columns(r, 2);
    r->names[0] = copy_text("user");
    r->names[1] = copy_text("password");
    result_value(r, login.user, strlen(login.user), false);
    result_value(r, login.password, strlen(login.password), false);
    r->rows = 1;
    vault_forget(&login);
}

static void vault_close(Session *s) { s->conn = NULL; }
static void vault_cancel(Session *s) { (void)s; }

const Engine vault_engine = { vault_open, vault_run, vault_close, vault_cancel, .loader = NULL };

// The two parts that need no server, for their tests.

static char *given(const uint8_t *p, size_t len) { return copy_bytes(p, len); }

static int64_t answer(Buf *b, uint8_t *out, size_t room) {
    size_t n = b->len;
    if (n && n <= room) memcpy(out, b->data, n);
    wipe_buf(b);
    return (int64_t)n;
}

// What an answer of Vault means, as the name of the failure, the user and the password, with a 0x1e between them.
int64_t bql_vault_read(uint32_t code, uint32_t kind, const uint8_t *body, size_t len, uint8_t *out, size_t room) {
    char *text = given(body, len);
    VaultLogin login = { 0 };
    const char *name = understand((int)code, (int)kind, text, len, &login);
    Buf b = { 0 };
    buf_say(&b, name ? name : "");
    buf_say(&b, "\x1e");
    buf_say(&b, login.user ? login.user : "");
    buf_say(&b, "\x1e");
    buf_say(&b, login.password ? login.password : "");
    vault_forget(&login);
    free(text);
    return answer(&b, out, room);
}

// Where Vault would be asked, as the address, the namespace, the CA file and the token file, with a 0x1e between them.
int64_t bql_vault_settle(const uint8_t *address, size_t address_len, const uint8_t *space, size_t space_len, const uint8_t *file, size_t file_len,
                         const uint8_t *agent, size_t agent_len, const uint8_t *env_address, size_t env_address_len, const uint8_t *env_space, size_t env_space_len,
                         const uint8_t *cacert, size_t cacert_len, const uint8_t *home, size_t home_len, uint8_t *out, size_t room) {
    char *all[] = { given(address, address_len), given(space, space_len), given(file, file_len), given(agent, agent_len),
                    given(env_address, env_address_len), given(env_space, env_space_len), given(cacert, cacert_len), given(home, home_len) };
    VaultAsk ask = { .address = all[0], .namespace_ = all[1], .token_file = all[2] };
    VaultEnv env = { all[3], all[4], all[5], all[6], all[7] };
    VaultWhere where;
    settle(&ask, &env, &where);
    Buf b = { 0 };
    const char *parts[] = { where.address, where.namespace_, where.cacert, where.token_file };
    for (int i = 0; i < 4; i++) {
        if (i) buf_say(&b, "\x1e");
        buf_say(&b, parts[i]);
    }
    settled_free(&where);
    for (int i = 0; i < 8; i++) free(all[i]);
    return answer(&b, out, room);
}

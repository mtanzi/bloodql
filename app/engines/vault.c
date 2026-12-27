// A client for HashiCorp Vault that reads logins, and renews and ends their leases. The person signs in with the Vault CLI, which leaves a token in a file.
// A token helper, the program that `~/.vault` can name to keep tokens elsewhere, is not supported yet and is never run.
// Neither the token nor a password that was read ever goes into a message, a log, an argument or a file.
#include "vault.h"
#include "begin.h"
#include "lease.h"
#include "pack.h"
#include "read.h"
#include "web.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// An answer with a login is a few hundred bytes, and a token is about a hundred.
enum { MOST_ANSWER = 64 * 1024, MOST_TOKEN = 8 * 1024, MOST_VALUE = 4 * 1024 };
// Every read from the server has its own limit of ten seconds. This one is for all of it, so a server that says a little
// now and then cannot hold anything up.
enum { MOST_SECONDS = 20 };
// The thread that asks goes on after that, to give back a lease that comes late, but not for longer than this.
enum { MOST_THREAD = 30 };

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
    secret_wipe(login->lease);
    *login = (VaultLogin){ 0 };
}

// Where to ask, after what the connection leaves open is filled in.

typedef struct {
    const char *agent_address, *address, *namespace_, *cacert, *home;
} VaultEnv;

static const char *either(const char *first, const char *second) {
    return first && *first ? first : second ? second : "";
}

static char *joined(const char *a, const char *b) {
    Buf out = { 0 };
    web_say(&out, a);
    web_say(&out, b);
    return out.data;
}

// A path as a person writes it, where `~/` is the home folder.
static char *file_of(const char *file, const char *home) {
    return *home && !strncmp(file, "~/", 2) ? joined(home, file + 1) : copy_text(file);
}

// The same order as the `vault` program. Its default token file has no setting in a connection.
static void settle(const VaultAsk *ask, const VaultEnv *env, VaultWhere *where) {
    where->address = copy_text(either(ask->address, either(env->agent_address, env->address)));
    where->namespace_ = copy_text(either(ask->namespace_, env->namespace_));
    const char *ca = either(ask->cacert, "");
    where->own_ca = *ca != 0;
    const char *file = either(ask->token_file, ""), *home = either(env->home, "");
    where->cacert = *ca ? file_of(ca, home) : copy_text(either(env->cacert, ""));
    if (!*file) where->token_file = *home ? joined(home, "/.vault-token") : copy_text("");
    else where->token_file = file_of(file, home);
}

void vault_place_free(VaultWhere *w) {
    free(w->address);
    free(w->namespace_);
    free(w->cacert);
    free(w->token_file);
    *w = (VaultWhere){ 0 };
}

// In `bloodql mcp` the environment is that of the agent program, so it does not say where the token goes, in which
// namespace, or whose certificate to trust. Set once, before anything asks Vault. `SSL_CERT_FILE` and `SSL_CERT_DIR` of
// OpenSSL still say what the system trusts, so that environment has to be trusted all the same.
static bool address_is_written;

void bql_vault_address_written(void) { address_is_written = true; }

// A dump of this process would hold the token and the logins, so none is written once Vault is in use.
static void no_core_dumps(void) {
    // Linux hands a dump to a crash handler through a pipe whatever the limit says, unless the process is not dumpable.
#ifdef PR_SET_DUMPABLE
    prctl(PR_SET_DUMPABLE, 0);
#endif
    struct rlimit limit;
    if (getrlimit(RLIMIT_CORE, &limit) != 0 || !limit.rlim_cur) return;
    limit.rlim_cur = 0;
    setrlimit(RLIMIT_CORE, &limit);
}

bool vault_ask_of(const Statement *settings, VaultAsk *ask) {
    if (settings->params < 7) return false;
    for (int i = 0; i < 7; i++) if (!settings->values[i]) return false;
    char **v = settings->values;
    *ask = (VaultAsk){ .path = settings->sql, .address = v[0], .namespace_ = v[1], .token_file = v[2], .kind = atoi(v[3]),
                       .cacert = v[4], .user_key = v[5], .password_key = v[6] };
    return true;
}

void vault_place(const VaultAsk *ask, VaultWhere *where) {
    no_core_dumps();
    VaultEnv env = { address_is_written ? NULL : getenv("VAULT_AGENT_ADDR"), address_is_written ? NULL : getenv("VAULT_ADDR"),
                     address_is_written ? NULL : getenv("VAULT_NAMESPACE"), address_is_written ? NULL : getenv("VAULT_CACERT"), getenv("HOME") };
    settle(ask, &env, where);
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

// Whether the text is a token as Vault makes one. Anything else in the file, such as an API key, stays on this computer.
// The newer ones begin hvs., hvb. or hvr. and the older ones s., b. or r. At least 24 letters follow, and a token of a
// namespace ends in a dot and the id of that namespace.
static bool token_shaped(const char *token) {
    const char *p = token;
    if (!strncmp(p, "hv", 2)) p += 2;
    if (!*p || !strchr("sbr", *p) || p[1] != '.') return false;
    p += 2;
    const char *plain = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    size_t n = 0;
    while (p[n] && (strchr(plain, p[n]) || p[n] == '-' || p[n] == '_')) n++;
    if (n < 24) return false;
    p += n;
    if (!*p) return true;
    size_t space = *p == '.' ? strspn(p + 1, plain) : 0;
    return space && !p[1 + space];
}

// Whether somebody wrote a token where something else goes. Anything that begins as the newer tokens do counts, also one
// that was cut short, and otherwise only a whole token. The form and this client both ask here.
static bool token_written(const char *text) {
    text += strspn(text, " \t\r\n");
    if (!strncmp(text, "hvs.", 4) || !strncmp(text, "hvb.", 4) || !strncmp(text, "hvr.", 4)) return true;
    size_t n = strlen(text);
    while (n && strchr(" \t\r\n", text[n - 1])) n--;
    char *one = copy_bytes((const uint8_t *)text, n);
    bool yes = token_shaped(one);
    secret_wipe(one);
    return yes;
}

uint32_t bql_vault_token_written(const uint8_t *text, size_t len) {
    char *one = copy_bytes(text, len);
    bool yes = token_written(one);
    secret_wipe(one);
    return yes;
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

// The same blanks as `json_over` steps over, or the walk would stop where the check did not.
static const char *blank(const char *p, const char *end) {
    while (p < end && isspace((unsigned char)*p)) p++;
    return p;
}

// Where the value of a name begins in the object at `p`, or null.
static const char *member(const char *p, const char *end, const char *name) {
    if (!p) return NULL;
    p = blank(p, end);
    if (p >= end || *p != '{') return NULL;
    for (p = blank(p + 1, end); p < end && *p == '"';) {
        const char *stop = json_over(p, end, 0);
        if (!stop) return NULL;
        Buf key = { 0 };
        json_plain(&key, p + 1, (size_t)(stop - p) - 2);
        bool same = key.len == strlen(name) && !memcmp(key.data, name, key.len);
        free(key.data);
        p = blank(stop, end);
        if (p >= end) return NULL;
        p = blank(p + 1, end);
        if (same) return p;
        const char *after = json_over(p, end, 0);
        if (!after) return NULL;
        p = blank(after, end);
        if (p < end && *p == ',') p = blank(p + 1, end);
    }
    return NULL;
}

// The text at `p` as a copy, or null when there is none, when it is empty or when it cannot be a name or a password.
static char *text_at(const char *p, const char *end) {
    if (!p || p >= end || *p != '"') return NULL;
    const char *stop = json_over(p, end, 0);
    if (!stop) return NULL;
    // All the room at once, since what it holds is never longer than what it was written as, and growing would leave a copy.
    Buf b = { 0 };
    buf_room(&b, (size_t)(stop - p));
    json_plain(&b, p + 1, (size_t)(stop - p) - 2);
    char *out = b.len && b.len <= MOST_VALUE && !memchr(b.data, 0, b.len) ? copy_bytes((const uint8_t *)b.data, b.len) : NULL;
    wipe_buf(&b);
    return out;
}

// The number at `p`, or zero when there is none.
static uint32_t number_at(const char *p, const char *end) {
    uint64_t n = 0;
    for (; p && p < end && *p >= '0' && *p <= '9' && n <= UINT32_MAX; p++) n = n * 10 + (uint64_t)(*p - '0');
    return n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
}

// The lease of an answer, which stands beside `data`. One without an id or a time is no lease.
static void lease_of(const char *top, const char *end, VaultLogin *login) {
    login->lease = text_at(member(top, end, "lease_id"), end);
    login->duration = number_at(member(top, end, "lease_duration"), end);
    const char *renews = member(top, end, "renewable");
    login->renewable = renews && end - renews >= 4 && !memcmp(renews, "true", 4);
    if (login->lease && login->duration && sendable(login->lease)) return;
    secret_wipe(login->lease);
    login->lease = NULL;
    login->duration = 0;
    login->renewable = false;
}

// Which keys of a KV secret did not give a login. Only their names are said, never a value. A token that was written
// where a name goes is not repeated.
static void say_missing(char *out, size_t room, const char *user_key, bool no_user, bool user_there, const char *password_key,
                        bool no_password, bool password_there) {
    if (token_written(user_key)) user_key = "for the username";
    if (token_written(password_key)) password_key = "for the password";
    if (no_user && no_password && !user_there && !password_there) snprintf(out, room, "The keys %.100s and %.100s were not found.", user_key, password_key);
    else {
        const char *key = no_user ? user_key : password_key;
        bool there = no_user ? user_there : password_there;
        snprintf(out, room, there ? "The key %.100s holds no text to sign in with." : "The key %.100s was not found.", key);
    }
}

// Whether `data` is that of KV version 2, which puts the values in `data` and says beside them in `metadata` which
// version of the secret they are and when it was made.
static bool is_version_2(const char *data, const char *end) {
    const char *values = member(data, end, "data"), *about = member(data, end, "metadata");
    const char *version = member(about, end, "version"), *made = member(about, end, "created_time");
    return values && values < end && *values == '{' && version && version < end && *version >= '0' && *version <= '9'
           && made && made < end && *made == '"';
}

// What an answer with this status means. Null when it gave a login, and otherwise the name of the failure. `body` has a
// zero byte after its end.
//
// The keys `username` and `password` are what Vault's database engine answers with, for dynamic and static roles. A KV
// secret holds them under these names unless the connection names others. The values of a KV version 1 secret are in
// `data`, as those of the database engine are, and those of version 2 are one level further down, in `data.data`.
// `is_version_2` tells the two apart, so the connection does not have to.
// `missing` gets the keys of a KV secret that gave no login.
static const char *understand(int code, int kind, const char *body, size_t len, const char *user_key, const char *password_key,
                              VaultLogin *login, char *missing, size_t room) {
    if (len > MOST_ANSWER) return "vault-answer";
    // Vault answers so when its database is down or the statements of a role fail, which is no fault of the address.
    if (code == 500 || code == 502) return "vault-server";
    // Vault says these three clearly, so each has a name of its own. A standby sends on to the active server, and a redirect
    // is never followed.
    if (code == 503) return "vault-sealed";
    if (code == 429) return "vault-busy";
    if (code >= 300 && code < 400) return "vault-redirect";
    // Vault says `invalid token` for one that is wrong, expired or revoked, and only `permission denied` for a policy.
    if (code == 401) return "vault-token";
    if (code == 403) return strstr(body, "invalid token") || strstr(body, "bad token") ? "vault-token" : "vault-denied";
    if (code == 404) return "vault-path";
    if (code == 400 && strstr(body, "unknown role")) return "vault-path";
    if (code != 200 || !is_json(body, len)) return "vault-answer";
    const char *end = body + len, *data = member(body, end, "data");
    // The lease first, so that one that came without a login can still be given back.
    lease_of(body, end, login);
    if (!data || *data != '{') return "vault-answer";
    bool kv = kind == VAULT_KV;
    if (kv && is_version_2(data, end)) data = member(data, end, "data");
    if (!kv || !*user_key) user_key = "username";
    if (!kv || !*password_key) password_key = "password";
    const char *user = member(data, end, user_key), *password = member(data, end, password_key);
    login->user = text_at(user, end);
    login->password = text_at(password, end);
    // The lease is held whatever type the connection names, since the answer says whether there is one.
    if (login->user && login->password) return NULL;
    if (kv) say_missing(missing, room, user_key, !login->user, user != NULL, password_key, !login->password, password != NULL);
    secret_wipe(login->user);
    secret_wipe(login->password);
    login->user = login->password = NULL;
    return "vault-no-login";
}

// `renamed` is for a KV secret whose keys the connection names, so the message does not speak of other ones.
static void explain(Result *r, const char *name, int code, const char *host, const char *path, bool renamed) {
    char why[700];
    if (!strcmp(name, "vault-token")) snprintf(why, sizeof why, "Vault did not accept the token, which may have expired. Sign in with vault login again.");
    else if (!strcmp(name, "vault-path")) snprintf(why, sizeof why, "Vault has nothing at %.200s. Check the secret path and its type.", path);
    else if (!strcmp(name, "vault-denied")) snprintf(why, sizeof why, "Vault does not let this token read %.200s. Ask for a policy that allows it, or sign in with vault login again if the token has expired.", path);
    else if (!strcmp(name, "vault-server")) snprintf(why, sizeof why, "Vault at %.255s had an error of its own, with status %d. Its log says more, often about the database or the role.", host, code);
    else if (!strcmp(name, "vault-sealed")) snprintf(why, sizeof why, "Vault at %.255s is sealed or not ready. Somebody there has to unseal it.", host);
    else if (!strcmp(name, "vault-busy")) snprintf(why, sizeof why, "Vault at %.255s takes no more requests right now. Wait a moment and try again.", host);
    else if (!strcmp(name, "vault-redirect")) snprintf(why, sizeof why, "Vault at %.255s sends on to another server, which BloodQL does not follow. Write the address of the active server.", host);
    else if (!strcmp(name, "vault-no-login") && renamed) snprintf(why, sizeof why, "The secret at %.200s has no login under the key names of this connection. Check the secret path, its type and the key names.", path);
    else if (!strcmp(name, "vault-no-login")) snprintf(why, sizeof why, "The secret at %.200s has no username and password. Check the secret path and its type.", path);
    else snprintf(why, sizeof why, "The answer of Vault at %.255s was not understood, with status %d. Check the address, the type of the secret and that Vault is unsealed.", host, code);
    fail(r, name, why);
}

// The work runs on a thread of its own. Looking up a name can take any time, and a server can send a byte now and then,
// so the caller stops waiting after `MOST_SECONDS` and the thread clears up behind itself.

// What is asked for.
enum { ASK_READ, ASK_RENEW, ASK_REVOKE, ASK_LOOKUP };

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t done;
    bool over, left;
    // The socket while the thread talks, or -1, and whether it has finished talking.
    int fd;
    bool talked;
    char *url, *ca, *path, *headers, *body, *user_key, *password_key;
    bool own_ca;
    // Its path points into `url`.
    Address at;
    int kind, what;
    // The status of the answer, or zero when none came.
    int status;
    VaultLogin login;
    Result *said;
    // Where it was asked, to give back a lease that comes after nobody waits.
    VaultWhere where;
    // A read that may make a database user. `sent` once the request is on its way, `unsure` when no whole answer came, and
    // `told` when the caller has said that a user may remain.
    bool makes_user, sent, unsure, told;
} Job;

#define MAY_REMAIN " A database user may remain until its time runs out."

static void job_free(Job *j) {
    vault_forget(&j->login);
    secret_wipe(j->headers);
    secret_wipe(j->body);
    vault_place_free(&j->where);
    free(j->url);
    free(j->ca);
    free(j->path);
    free(j->user_key);
    free(j->password_key);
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
    // Without encryption nothing tells who answers, and `localhost` also leads to `::1`, where another program may listen.
    const char *to = !j->at.tls && !strcmp(host, "localhost") ? "127.0.0.1" : host;
    // The connection first, so that the handshake is under the deadline of the thread as well.
    bool reached = web_reach_trusting(&web.wire, &own, to, j->at.port, false, *j->ca ? j->ca : "system", why);
    if (reached) {
        pthread_mutex_lock(&j->lock);
        j->fd = web.wire.fd;
        pthread_mutex_unlock(&j->lock);
        if (j->at.tls && !wire_encrypt(&web.wire, &own, why)) reached = false;
    }
    if (!reached) {
        if (why->code && !strcmp(why->code, "certificate")) {
            snprintf(text, sizeof text, "The certificate of Vault at %.255s is not trusted or is for another name. %s, and check the address.", host,
                     j->own_ca ? "Check that the CA certificate of this connection is the one of its CA" : "Name the file of its CA under CA certificate or in VAULT_CACERT");
            fail(j->said, "vault-certificate", text);
        } else if (why->error && strstr(why->error, "The CA file could not be read")) {
            fail(j->said, "vault-certificate", j->own_ca ? "The CA certificate of this connection could not be read as a certificate. Check the file."
                 : "The CA file in VAULT_CACERT could not be read as a certificate. Check the file.");
        } else {
            snprintf(text, sizeof text, "Could not reach Vault at %.255s. %.400s Check the address and that Vault runs.", host, why->error ? why->error : "");
            fail(j->said, "vault-unreachable", text);
        }
        goto close;
    }
    pthread_mutex_lock(&j->lock);
    j->sent = true;
    pthread_mutex_unlock(&j->lock);
    if (!web_send(&web, &j->at, j->what == ASK_READ || j->what == ASK_LOOKUP ? "GET" : "PUT", j->headers, j->body)) {
        j->unsure = true;
        snprintf(text, sizeof text, "Vault at %.255s did not answer. Check the address and that Vault runs.%s", host, j->makes_user ? MAY_REMAIN : "");
        fail(j->said, "vault-unreachable", text);
    } else {
        // All the room at once, so no copy of the password stays behind while it grows. One byte more tells a long one.
        body = calloc(1, MOST_ANSWER + 2);
        if (!body) abort();
        size_t n = 0, got;
        j->status = web.code;
        // Ending a lease is answered with no body.
        while (web.code != 204 && n <= MOST_ANSWER && (got = web_some(&web, body + n, MOST_ANSWER + 1 - n)) > 0) n += got;
        const char *name;
        char missing[300] = "";
        j->unsure = web.code == 200 && !is_json(body, n);
        if (j->what == ASK_READ) {
            // A status without a login in it speaks for itself. One that was cut off is not JSON.
            name = understand(web.code, j->kind, body, n, j->user_key, j->password_key, &j->login, missing, sizeof missing);
        } else if (j->what == ASK_RENEW) {
            const char *end = body + n;
            bool json = web.code == 200 && n <= MOST_ANSWER && is_json(body, n);
            if (json) lease_of(body, end, &j->login);
            name = j->login.lease ? NULL : "vault-answer";
        } else if (j->what == ASK_LOOKUP) {
            // How many seconds the token has, where zero is for good.
            const char *end = body + n;
            const char *ttl = web.code == 200 && n <= MOST_ANSWER && is_json(body, n) ? member(member(body, end, "data"), end, "ttl") : NULL;
            j->login.duration = number_at(ttl, end);
            name = ttl ? NULL : "vault-answer";
        } else {
            name = web.code == 204 || web.code == 200 ? NULL : "vault-answer";
        }
        if (name) explain(j->said, name, web.code, host, j->path, j->kind == VAULT_KV && (*j->user_key || *j->password_key));
        if (*missing) j->said->hint = copy_text(missing);
        wipe(body, MOST_ANSWER + 2);
    }
close:
    // Before the socket is closed, so that the deadline never cuts another one of the same number.
    pthread_mutex_lock(&j->lock);
    j->fd = -1;
    pthread_mutex_unlock(&j->lock);
    wire_forget(&web.wire);
    wire_close(&web.wire);
    free(body);
    result_drop(why);
    free(own.target);
    free(own.papers);
    pthread_mutex_destroy(&own.lock);
}

// Nobody waits for this answer any more. The lease it brought is given back before the login is forgotten.
static void late(Job *j) {
    if (j->login.lease) {
        vault_unrevoked(&j->where, j->path, vault_revoke(&j->where, j->login.lease));
    } else if (j->makes_user && j->unsure && !j->told) vault_lost(j->path);
    vault_late_end();
}

// A server that sends a little now and then ends no single read, so after a while the connection is cut.
static void *deadline_main(void *arg) {
    Job *j = arg;
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += MOST_THREAD;
    pthread_mutex_lock(&j->lock);
    for (int why = 0; !j->talked && why != ETIMEDOUT; ) why = pthread_cond_timedwait(&j->done, &j->lock, &until);
    if (!j->talked && j->fd >= 0) shutdown(j->fd, SHUT_RDWR);
    pthread_mutex_unlock(&j->lock);
    return NULL;
}

static void *job_main(void *arg) {
    Job *j = arg;
    pthread_t deadline;
    bool minded = pthread_create(&deadline, NULL, deadline_main, j) == 0;
    talk(j);
    pthread_mutex_lock(&j->lock);
    j->talked = true;
    pthread_cond_broadcast(&j->done);
    pthread_mutex_unlock(&j->lock);
    if (minded) pthread_join(deadline, NULL);
    pthread_mutex_lock(&j->lock);
    j->over = true;
    bool left = j->left;
    pthread_cond_signal(&j->done);
    pthread_mutex_unlock(&j->lock);
    if (left) {
        if (j->what == ASK_READ) late(j);
        job_free(j);
    }
    return NULL;
}

bool vault_stopped(Session *s) {
    if (!s) return false;
    pthread_mutex_lock(&s->lock);
    bool yes = s->cancelled || s->closing;
    pthread_mutex_unlock(&s->lock);
    return yes;
}

// Takes over the job, and fills `login` or `r` from it.
static void wait_for_job(Session *s, Job *j, VaultLogin *login, int *status, Result *r) {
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
    for (int tenths = 0; !j->over && tenths < MOST_SECONDS * 10 && !vault_stopped(s); tenths++) {
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_nsec += 100 * 1000 * 1000;
        if (until.tv_nsec >= 1000000000) { until.tv_sec++; until.tv_nsec -= 1000000000; }
        pthread_cond_timedwait(&j->done, &j->lock, &until);
    }
    if (!j->over) {
        j->left = true;
        // Counted from now, so that quitting waits for the answer and for giving its lease back.
        if (j->what == ASK_READ) vault_late_begin();
        bool remains = j->makes_user && j->sent && !vault_stopped(s);
        j->told = remains;
        pthread_mutex_unlock(&j->lock);
        fail(r, "vault-unreachable", remains ? "Vault took too long to answer. Check the address and that Vault runs." MAY_REMAIN
                                             : "Vault took too long to answer. Check the address and that Vault runs.");
        return;
    }
    pthread_mutex_unlock(&j->lock);
    *status = j->status;
    if (j->said->error) {
        // A lease without a login is of no use to anybody, so it is given back.
        if (j->what == ASK_READ && j->login.lease) vault_end_lease(&j->where, j->login.lease, j->path);
        fail(r, j->said->code, j->said->error);
        free(r->hint);
        r->hint = j->said->hint ? copy_text(j->said->hint) : NULL;
    }
    else { *login = j->login; j->login = (VaultLogin){ 0 }; }
    job_free(j);
}

static bool readable_file(const char *path) {
    struct stat about;
    return stat(path, &about) == 0 && S_ISREG(about.st_mode) && access(path, R_OK) == 0;
}

// One request to the Vault at `where`. `send` is the body of a `PUT`, or null for reading a secret. Fills `login` with
// what was read, or with the lease that was renewed, and returns the status, or zero when no answer came.
static int ask_vault(Session *s, const VaultWhere *where, const VaultAsk *ask, int what, const char *api_path, const char *send, VaultLogin *login, Result *r) {
    *login = (VaultLogin){ 0 };
    Job *j = calloc(1, sizeof *j);
    if (!j) abort();
    pthread_mutex_init(&j->lock, NULL);
    pthread_cond_init(&j->done, NULL);
    j->fd = -1;
    j->said = result_new();
    j->kind = ask ? ask->kind : 0;
    j->user_key = copy_text(ask ? either(ask->user_key, "") : "");
    j->password_key = copy_text(ask ? either(ask->password_key, "") : "");
    j->own_ca = where->own_ca;
    j->what = what;
    j->body = send ? copy_text(send) : NULL;
    j->path = copy_text(api_path);
    j->ca = copy_text(where->cacert);
    j->where = (VaultWhere){ copy_text(where->address), copy_text(where->namespace_), copy_text(where->cacert), copy_text(where->token_file), where->own_ca };
    j->makes_user = what == ASK_READ && (j->kind == VAULT_DYNAMIC || strstr(api_path, "/creds/"));
    Buf url = { 0 }, headers = { 0 };
    char *token = calloc(1, MOST_TOKEN);
    if (!token) abort();
    bool path = secret_url(&url, where->address, api_path);
    j->url = url.data;
    const char *wrong;
    char text[900];
    // A token written in a field would be said in a message about that field, or sent as part of an address.
    if (ask && ask->kind > VAULT_KV) fail(r, "vault-type", "This connection was made by a newer version of BloodQL, which reads a type of secret that this one does not know. Update BloodQL, or choose another Type.");
    else if (token_written(where->address)) fail(r, "vault-address", "The address of Vault is written as a token. Write the address there, and keep the token in its file.");
    else if (token_written(where->namespace_)) fail(r, "vault-address", "The Vault namespace is written as a token. Write the name of the namespace there.");
    else if (token_written(where->token_file)) fail(r, "vault-token-file", "The Vault token file is written as a token. Write the path of the file that holds it.");
    else if (token_written(where->cacert)) fail(r, "vault-certificate", "The CA certificate is written as a token. Write the path of the file of the CA.");
    else if (token_written(api_path)) fail(r, "vault-path", "The secret path is written as a token. Write it like database/creds/shop.");
    else if (token_written(j->user_key) || token_written(j->password_key))
        fail(r, "vault-no-login", "A key name is written as a token. Write the name of the key in the secret.");
    else if (!*where->address && address_is_written)
        fail(r, "vault-address", "There is no address for Vault. It has to be written in the connection, under Sign in with, in Address. bloodql mcp takes none from VAULT_ADDR or VAULT_AGENT_ADDR.");
    else if (!*where->address) fail(r, "vault-address", "There is no address for Vault. Write one in the connection or set VAULT_ADDR.");
    else if (!path) fail(r, "vault-path", "The secret path could not be read. Write it like database/creds/shop.");
    // A question mark or a number sign would cut the path off.
    else if (strpbrk(where->address, "?#") || !web_address(j->url, &j->at)) fail(r, "vault-address", "The address of Vault could not be read. Write it like https://vault.example.com:8200.");
    // Anyone on the way could read the token and the password.
    else if (!j->at.tls && !web_here(j->at.host)) fail(r, "vault-address", "The address of Vault has to start with https://, except on this computer.");
    else if (!sendable(where->namespace_)) fail(r, "vault-address", "The Vault namespace has a sign in it that cannot be sent. Check it.");
    else if (*where->cacert && !readable_file(where->cacert))
        fail(r, "vault-certificate", where->own_ca ? "The CA certificate of this connection could not be read. Check the path." : "The CA file in VAULT_CACERT could not be read. Check the path.");
    else if (!*where->token_file) fail(r, "vault-token-file", "There is no home folder to find the Vault token in. Name the token file in the connection.");
    else if ((wrong = read_token(where->token_file, token, MOST_TOKEN))) {
        snprintf(text, sizeof text, wrong, where->token_file);
        fail(r, "vault-token-file", text);
    // A Vault on this computer also takes a token with an id somebody chose, as a dev server can have.
    } else if (!web_here(j->at.host) && !token_shaped(token)) {
        snprintf(text, sizeof text, "The file %s does not hold a Vault token. Sign in with vault login again. A Vault on another computer is only sent a token as Vault makes them, such as one that begins with hvs.", where->token_file);
        fail(r, "vault-token-file", text);
    } else {
        // All the room at once, so growing leaves no copy of the token behind.
        headers.cap = strlen(token) + strlen(where->namespace_) + 128;
        headers.data = calloc(1, headers.cap);
        if (!headers.data) abort();
        web_say(&headers, "X-Vault-Request: true\r\nX-Vault-Token: ");
        web_say(&headers, token);
        web_say(&headers, "\r\n");
        if (*where->namespace_) {
            web_say(&headers, "X-Vault-Namespace: ");
            web_say(&headers, where->namespace_);
            web_say(&headers, "\r\n");
        }
        j->headers = headers.data;
    }
    wipe(token, MOST_TOKEN);
    free(token);
    int status = 0;
    // The thread owns the job from here on.
    if (j->headers) wait_for_job(s, j, login, &status, r);
    else job_free(j);
    return status;
}

bool vault_read_at(Session *s, const VaultWhere *where, const VaultAsk *ask, VaultLogin *login, Result *r) {
    ask_vault(s, where, ask, ASK_READ, ask->path, NULL, login, r);
    return login->user != NULL;
}

// `{"lease_id":"…"` and then `more`, which closes it.
static char *about_lease(const char *lease, const char *more) {
    // All the room at once, so growing leaves no copy of the lease id behind.
    Buf b = { .cap = 2 * strlen(lease) + strlen(more) + 32 };
    b.data = calloc(1, b.cap);
    if (!b.data) abort();
    web_say(&b, "{\"lease_id\":\"");
    for (const char *p = lease; *p; p++) {
        if (*p == '"' || *p == '\\') web_push(&b, "\\", 1);
        web_push(&b, p, 1);
    }
    web_say(&b, "\"");
    web_say(&b, more);
    return b.data;
}

int vault_renew(const VaultWhere *where, const char *lease, uint32_t increment, uint32_t *granted, bool *renewable) {
    char more[64];
    snprintf(more, sizeof more, ",\"increment\":%u}", increment);
    char *send = about_lease(lease, more);
    VaultLogin said;
    Result *r = result_new();
    int status = ask_vault(NULL, where, NULL, ASK_RENEW, "sys/leases/renew", send, &said, r);
    int how = said.lease ? 1 : status >= 400 && status < 500 && status != 429 ? -1 : 0;
    if (how == 1) { *granted = said.duration; *renewable = said.renewable; }
    vault_forget(&said);
    result_drop(r);
    secret_wipe(send);
    return how;
}

int vault_revoke(const VaultWhere *where, const char *lease) {
    // Vault answers only once the user is gone, so a failure is known.
    char *send = about_lease(lease, ",\"sync\":true}");
    VaultLogin said;
    Result *r = result_new();
    int status = ask_vault(NULL, where, NULL, ASK_REVOKE, "sys/leases/revoke", send, &said, r);
    result_drop(r);
    secret_wipe(send);
    return status == 204 || status == 200 ? 1 : status >= 400 && status < 500 && status != 429 ? -1 : 0;
}

int vault_token_left(const VaultWhere *where, uint32_t *seconds) {
    VaultLogin said;
    Result *r = result_new();
    int status = ask_vault(NULL, where, NULL, ASK_LOOKUP, "auth/token/lookup-self", NULL, &said, r);
    int how = status == 200 && !r->error ? 1 : status >= 400 && status < 500 && status != 429 ? -1 : 0;
    *seconds = how == 1 ? said.duration : 0;
    vault_forget(&said);
    result_drop(r);
    return how;
}

uint64_t vault_token_stamp(const VaultWhere *where) {
    struct stat about;
    if (stat(where->token_file, &about) != 0) return 0;
#ifdef __APPLE__
    struct timespec at = about.st_mtimespec;
#else
    struct timespec at = about.st_mtim;
#endif
    // Any change of the file changes this, which is all it is for.
    return ((uint64_t)at.tv_sec * 1000000000u + (uint64_t)at.tv_nsec) ^ ((uint64_t)about.st_ino << 20) ^ (uint64_t)about.st_size;
}

// The two parts that need no server, for their tests.

static char *given(const uint8_t *p, size_t len) { return copy_bytes(p, len); }

static int64_t answer(Buf *b, uint8_t *out, size_t room) {
    size_t n = b->len;
    if (n && n <= room) memcpy(out, b->data, n);
    wipe_buf(b);
    return (int64_t)n;
}

// What an answer of Vault means, as the name of the failure, the user, the password, the lease, its seconds, whether
// it can be renewed and which keys were not found, with a 0x1e between them.
int64_t bql_vault_read(uint32_t code, uint32_t kind, const uint8_t *body, size_t len, const uint8_t *user_key, size_t user_key_len,
                       const uint8_t *password_key, size_t password_key_len, uint8_t *out, size_t room) {
    char *text = given(body, len), *user = given(user_key, user_key_len), *password = given(password_key, password_key_len);
    VaultLogin login = { 0 };
    char missing[300] = "";
    const char *name = understand((int)code, (int)kind, text, len, user, password, &login, missing, sizeof missing);
    Buf b = { 0 };
    buf_say(&b, name ? name : "");
    buf_say(&b, "\x1e");
    buf_say(&b, login.user ? login.user : "");
    buf_say(&b, "\x1e");
    buf_say(&b, login.password ? login.password : "");
    buf_say(&b, "\x1e");
    buf_say(&b, login.lease ? login.lease : "");
    char more[32];
    snprintf(more, sizeof more, "\x1e%u\x1e%s", login.duration, login.renewable ? "true" : "false");
    buf_say(&b, more);
    buf_say(&b, "\x1e");
    buf_say(&b, missing);
    vault_forget(&login);
    free(text);
    free(user);
    free(password);
    return answer(&b, out, room);
}

// Where Vault would be asked, as the address, the namespace, the CA file and the token file, with a 0x1e between them.
int64_t bql_vault_settle(const uint8_t *address, size_t address_len, const uint8_t *space, size_t space_len, const uint8_t *file, size_t file_len,
                         const uint8_t *agent, size_t agent_len, const uint8_t *env_address, size_t env_address_len, const uint8_t *env_space, size_t env_space_len,
                         const uint8_t *cacert, size_t cacert_len, const uint8_t *home, size_t home_len, const uint8_t *own_ca, size_t own_ca_len,
                         uint8_t *out, size_t room) {
    char *all[] = { given(address, address_len), given(space, space_len), given(file, file_len), given(agent, agent_len),
                    given(env_address, env_address_len), given(env_space, env_space_len), given(cacert, cacert_len), given(home, home_len),
                    given(own_ca, own_ca_len) };
    VaultAsk ask = { .address = all[0], .namespace_ = all[1], .token_file = all[2], .cacert = all[8] };
    VaultEnv env = { all[3], all[4], all[5], all[6], all[7] };
    VaultWhere where;
    settle(&ask, &env, &where);
    Buf b = { 0 };
    const char *parts[] = { where.address, where.namespace_, where.cacert, where.token_file };
    for (int i = 0; i < 4; i++) {
        if (i) buf_say(&b, "\x1e");
        buf_say(&b, parts[i]);
    }
    vault_place_free(&where);
    for (int i = 0; i < 9; i++) free(all[i]);
    return answer(&b, out, room);
}

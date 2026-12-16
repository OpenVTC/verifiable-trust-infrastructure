// LD_PRELOAD shim (test only): AF_VSOCK over TCP, and the NSM ioctl over TCP. Transport only.
//   NITROSHIM_CID_MAP   "3=parent,16=enclave"  CID -> host for connect()
//   NITROSHIM_PEER_CID  CID reported for accepted/peer sockets (default 3)
//   NITROSHIM_LOCAL_CID CID reported by getsockname (default VMADDR_CID_ANY)
//   NITROSHIM_NSM_ADDR  host:port of the NSM emulator
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/vm_sockets.h>

#define NSM_IOCTL_REQUEST 0xC0200A00u
#define MAX_FD 65536

struct nsm_iovec { uint64_t addr, len; };
struct nsm_message { struct nsm_iovec request, response; };

static unsigned char vsock_fd[MAX_FD];

#define REAL(name) static __typeof__(name) *real_##name; \
  if (!real_##name) real_##name = (__typeof__(name) *)dlsym(RTLD_NEXT, #name)

static int tracked(int fd) { return fd >= 0 && fd < MAX_FD && vsock_fd[fd]; }
static void track(int fd, int on) { if (fd >= 0 && fd < MAX_FD) vsock_fd[fd] = on; }

static unsigned env_uint(const char *name, unsigned dflt) {
  const char *v = getenv(name);
  return v && *v ? (unsigned)strtoul(v, NULL, 0) : dflt;
}

// Resolve `host` (IPv4) into `out`, keeping `port`.
static int resolve(const char *host, uint16_t port, struct sockaddr_in *out) {
  struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *res;
  if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
  *out = *(struct sockaddr_in *)res->ai_addr;
  out->sin_port = htons(port);
  freeaddrinfo(res);
  return 0;
}

// Look up `cid` in NITROSHIM_CID_MAP.
static int cid_host(unsigned cid, char *host, size_t len) {
  const char *p = getenv("NITROSHIM_CID_MAP");
  while (p && *p) {
    char *end;
    unsigned c = (unsigned)strtoul(p, &end, 10);
    if (*end != '=') return -1;
    const char *h = end + 1, *comma = strchr(h, ',');
    size_t n = comma ? (size_t)(comma - h) : strlen(h);
    if (c == cid && n < len) { memcpy(host, h, n); host[n] = 0; return 0; }
    p = comma ? comma + 1 : NULL;
  }
  return -1;
}

static void to_vm(const struct sockaddr_in *in, unsigned cid, struct sockaddr *addr, socklen_t *len) {
  struct sockaddr_vm vm = { .svm_family = AF_VSOCK, .svm_port = ntohs(in->sin_port), .svm_cid = cid };
  if (!addr || !len) return;
  memcpy(addr, &vm, *len < sizeof vm ? *len : sizeof vm);
  *len = sizeof vm;
}

int socket(int domain, int type, int protocol) {
  REAL(socket);
  if (domain != AF_VSOCK) return real_socket(domain, type, protocol);
  int fd = real_socket(AF_INET, type, 0);
  track(fd, 1);
  return fd;
}

int connect(int fd, const struct sockaddr *addr, socklen_t len) {
  REAL(connect);
  if (!tracked(fd) || !addr || addr->sa_family != AF_VSOCK) return real_connect(fd, addr, len);
  const struct sockaddr_vm *vm = (const struct sockaddr_vm *)addr;
  char host[256];
  struct sockaddr_in in;
  if (cid_host(vm->svm_cid, host, sizeof host) || resolve(host, vm->svm_port, &in)) {
    errno = EHOSTUNREACH;
    return -1;
  }
  return real_connect(fd, (struct sockaddr *)&in, sizeof in);
}

int bind(int fd, const struct sockaddr *addr, socklen_t len) {
  REAL(bind);
  if (!tracked(fd) || !addr || addr->sa_family != AF_VSOCK) return real_bind(fd, addr, len);
  const struct sockaddr_vm *vm = (const struct sockaddr_vm *)addr;
  struct sockaddr_in in = { .sin_family = AF_INET, .sin_port = htons(vm->svm_port),
                            .sin_addr.s_addr = htonl(INADDR_ANY) };
  return real_bind(fd, (struct sockaddr *)&in, sizeof in);
}

int accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags) {
  REAL(accept4);
  if (!tracked(fd)) return real_accept4(fd, addr, len, flags);
  struct sockaddr_in in;
  socklen_t inlen = sizeof in;
  int c = real_accept4(fd, (struct sockaddr *)&in, &inlen, flags);
  if (c >= 0) { track(c, 1); to_vm(&in, env_uint("NITROSHIM_PEER_CID", 3), addr, len); }
  return c;
}

int accept(int fd, struct sockaddr *addr, socklen_t *len) { return accept4(fd, addr, len, 0); }

int getpeername(int fd, struct sockaddr *addr, socklen_t *len) {
  REAL(getpeername);
  if (!tracked(fd)) return real_getpeername(fd, addr, len);
  struct sockaddr_in in;
  socklen_t inlen = sizeof in;
  int r = real_getpeername(fd, (struct sockaddr *)&in, &inlen);
  if (r == 0) to_vm(&in, env_uint("NITROSHIM_PEER_CID", 3), addr, len);
  return r;
}

int getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
  REAL(getsockname);
  if (!tracked(fd)) return real_getsockname(fd, addr, len);
  struct sockaddr_in in;
  socklen_t inlen = sizeof in;
  int r = real_getsockname(fd, (struct sockaddr *)&in, &inlen);
  if (r == 0) to_vm(&in, env_uint("NITROSHIM_LOCAL_CID", VMADDR_CID_ANY), addr, len);
  return r;
}

// A duplicate of a vsock fd is a vsock fd (the VTA serves REST from a try_clone of its listener).
static int dup_track(int from, int to) {
  if (to >= 0) track(to, tracked(from));
  return to;
}

int dup(int fd) { REAL(dup); return dup_track(fd, real_dup(fd)); }
int dup2(int fd, int to) { REAL(dup2); return dup_track(fd, real_dup2(fd, to)); }
int dup3(int fd, int to, int flags) { REAL(dup3); return dup_track(fd, real_dup3(fd, to, flags)); }

int fcntl(int fd, int cmd, ...) {
  REAL(fcntl);
  va_list ap;
  va_start(ap, cmd);
  unsigned long arg = va_arg(ap, unsigned long);
  va_end(ap);
  int r = real_fcntl(fd, cmd, arg);
  return cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC ? dup_track(fd, r) : r;
}

int close(int fd) {
  REAL(close);
  track(fd, 0);
  return real_close(fd);
}

static int io_all(int fd, void *buf, size_t n, int wr) {
  for (size_t done = 0; done < n;) {
    ssize_t k = wr ? write(fd, (char *)buf + done, n - done) : read(fd, (char *)buf + done, n - done);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) return -1;
    done += (size_t)k;
  }
  return 0;
}

// One request per connection: u32be length + bytes each way.
static int nsm_call(struct nsm_message *m) {
  const char *addr = getenv("NITROSHIM_NSM_ADDR"), *colon = addr ? strrchr(addr, ':') : NULL;
  char host[256];
  struct sockaddr_in in;
  if (!colon || (size_t)(colon - addr) >= sizeof host) { errno = ENODEV; return -1; }
  memcpy(host, addr, (size_t)(colon - addr));
  host[colon - addr] = 0;
  if (resolve(host, (uint16_t)atoi(colon + 1), &in)) { errno = EHOSTUNREACH; return -1; }

  int s = socket(AF_INET, SOCK_STREAM, 0), err = EIO;
  uint32_t n = htonl((uint32_t)m->request.len);
  if (s < 0) return -1;
  if (connect(s, (struct sockaddr *)&in, sizeof in) || io_all(s, &n, 4, 1) ||
      io_all(s, (void *)(uintptr_t)m->request.addr, m->request.len, 1) || io_all(s, &n, 4, 0))
    goto out;
  n = ntohl(n);
  if (n > m->response.len) { err = EMSGSIZE; goto out; }
  if (io_all(s, (void *)(uintptr_t)m->response.addr, n, 0)) goto out;
  m->response.len = n;
  err = 0;
out:
  close(s);
  if (err) { errno = err; return -1; }
  return 0;
}

#ifdef __GLIBC__
int ioctl(int fd, unsigned long req, ...)
#else
int ioctl(int fd, int req, ...)
#endif
{
  REAL(ioctl);
  va_list ap;
  va_start(ap, req);
  void *arg = va_arg(ap, void *);
  va_end(ap);
  if ((unsigned)req == NSM_IOCTL_REQUEST) return nsm_call(arg);
  return real_ioctl(fd, req, arg);
}

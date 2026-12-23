#include "sn_honeypot.h"

#include <string.h>
#include "esp_netif.h"
#include "lwip/ip.h"
#include "lwip/tcp.h"

#include "sn_detect.h"

#define MAX_VISITORS 4
#define VISIT_S 8

// Everything below runs in lwIP's own task, using its callback API: no sockets and no extra task.
static struct tcp_pcb *s_listen[SN_MAX_PORTS];
static int s_visitors;

static err_t leave(struct tcp_pcb *pcb)
{
    tcp_arg(pcb, NULL);
    tcp_recv(pcb, NULL);
    tcp_err(pcb, NULL);
    tcp_poll(pcb, NULL, 0);
    s_visitors--;
    if (tcp_close(pcb) != ERR_OK) {
        tcp_abort(pcb);
        return ERR_ABRT; // tells lwIP the connection no longer exists
    }
    return ERR_OK;
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    if (!p) {
        return leave(pcb); // visitor hung up
    }
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static err_t on_poll(void *arg, struct tcp_pcb *pcb)
{
    uintptr_t age = (uintptr_t)arg + 1; // called once a second
    if (age >= VISIT_S) {
        return leave(pcb);
    }
    tcp_arg(pcb, (void *)age);
    return ERR_OK;
}

static void on_err(void *arg, err_t err) { s_visitors--; } // lwIP already freed the connection

static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
    if (err != ERR_OK || !pcb) {
        return ERR_VAL;
    }
    if (s_visitors >= MAX_VISITORS) {
        tcp_abort(pcb);
        return ERR_ABRT;
    }
    s_visitors++;
    tcp_arg(pcb, NULL);
    tcp_recv(pcb, on_recv);
    tcp_err(pcb, on_err);
    tcp_poll(pcb, on_poll, 2);
    const char *banner = pcb->local_port == 22   ? "SSH-2.0-OpenSSH_9.6\r\n"
                         : pcb->local_port == 23 ? "\r\nlogin: "
                         : pcb->local_port == 21 ? "220 FTP server ready\r\n"
                                                 : NULL;
    if (banner) {
        tcp_write(pcb, banner, strlen(banner), 0); // string literal: no copy needed
        tcp_output(pcb);
    }
    return ERR_OK;
}

typedef struct {
    const uint16_t *ports;
    int n;
} listen_ctx_t;

static esp_err_t do_listen(void *arg)
{
    const listen_ctx_t *c = arg;
    esp_err_t result = ESP_OK;
    for (int i = 0; i < SN_MAX_PORTS; i++) {
        if (s_listen[i]) {
            tcp_close(s_listen[i]);
            s_listen[i] = NULL;
        }
    }
    for (int i = 0; i < c->n; i++) {
        struct tcp_pcb *pcb = tcp_new(), *l = NULL;
        if (pcb) {
            ip_set_option(pcb, SOF_REUSEADDR); // earlier visitors may still hold connections on this port
        }
        if (pcb && tcp_bind(pcb, IP_ANY_TYPE, c->ports[i]) == ERR_OK) {
            l = tcp_listen_with_backlog(pcb, 2);
        }
        if (!l) {
            if (pcb) tcp_abort(pcb);
            result = ESP_FAIL;
            continue;
        }
        tcp_accept(l, on_accept);
        s_listen[i] = l;
    }
    return result;
}

esp_err_t sn_honeypot_listen(const uint16_t *ports, int n)
{
    listen_ctx_t c = {ports, n};
    return esp_netif_tcpip_exec(do_listen, &c);
}

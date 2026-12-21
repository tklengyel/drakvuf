/*********************IMPORTANT DRAKVUF LICENSE TERMS***********************
 *                                                                         *
 * DRAKVUF (C) 2014-2024 Tamas K Lengyel.                                  *
 * Tamas K Lengyel is hereinafter referred to as the author.               *
 * This program is free software; you may redistribute and/or modify it    *
 * under the terms of the GNU General Public License as published by the   *
 * Free Software Foundation; Version 2 ("GPL"), BUT ONLY WITH ALL OF THE   *
 * CLARIFICATIONS AND EXCEPTIONS DESCRIBED HEREIN.  This guarantees your   *
 * right to use, modify, and redistribute this software under certain      *
 * conditions.  If you wish to embed DRAKVUF technology into proprietary   *
 * software, alternative licenses can be acquired from the author.         *
 *                                                                         *
 * Note that the GPL places important restrictions on "derivative works",  *
 * yet it does not provide a detailed definition of that term.  To avoid   *
 * misunderstandings, we interpret that term as broadly as copyright law   *
 * allows.  For example, we consider an application to constitute a        *
 * derivative work for the purpose of this license if it does any of the   *
 * following with any software or content covered by this license          *
 * ("Covered Software"):                                                   *
 *                                                                         *
 * o Integrates source code from Covered Software.                         *
 *                                                                         *
 * o Reads or includes copyrighted data files.                             *
 *                                                                         *
 * o Is designed specifically to execute Covered Software and parse the    *
 * results (as opposed to typical shell or execution-menu apps, which will *
 * execute anything you tell them to).                                     *
 *                                                                         *
 * o Includes Covered Software in a proprietary executable installer.  The *
 * installers produced by InstallShield are an example of this.  Including *
 * DRAKVUF with other software in compressed or archival form does not     *
 * trigger this provision, provided appropriate open source decompression  *
 * or de-archiving software is widely available for no charge.  For the    *
 * purposes of this license, an installer is considered to include Covered *
 * Software even if it actually retrieves a copy of Covered Software from  *
 * another source during runtime (such as by downloading it from the       *
 * Internet).                                                              *
 *                                                                         *
 * o Links (statically or dynamically) to a library which does any of the  *
 * above.                                                                  *
 *                                                                         *
 * o Executes a helper program, module, or script to do any of the above.  *
 *                                                                         *
 * This list is not exclusive, but is meant to clarify our interpretation  *
 * of derived works with some common examples.  Other people may interpret *
 * the plain GPL differently, so we consider this a special exception to   *
 * the GPL that we apply to Covered Software.  Works which meet any of     *
 * these conditions must conform to all of the terms of this license,      *
 * particularly including the GPL Section 3 requirements of providing      *
 * source code and allowing free redistribution of the work as a whole.    *
 *                                                                         *
 * Any redistribution of Covered Software, including any derived works,    *
 * must obey and carry forward all of the terms of this license, including *
 * obeying all GPL rules and restrictions.  For example, source code of    *
 * the whole work must be provided and free redistribution must be         *
 * allowed.  All GPL references to "this License", are to be treated as    *
 * including the terms and conditions of this license text as well.        *
 *                                                                         *
 * Because this license imposes special exceptions to the GPL, Covered     *
 * Work may not be combined (even as part of a larger work) with plain GPL *
 * software.  The terms, conditions, and exceptions of this license must   *
 * be included as well.  This license is incompatible with some other open *
 * source licenses as well.  In some cases we can relicense portions of    *
 * DRAKVUF or grant special permissions to use it in other open source     *
 * software.  Please contact tamas.k.lengyel@gmail.com with any such       *
 * requests.  Similarly, we don't incorporate incompatible open source     *
 * software into Covered Software without special permission from the      *
 * copyright holders.                                                      *
 *                                                                         *
 * If you have any questions about the licensing restrictions on using     *
 * DRAKVUF in other works, are happy to help.  As mentioned above,         *
 * alternative license can be requested from the author to integrate       *
 * DRAKVUF into proprietary applications and appliances.  Please email     *
 * tamas.k.lengyel@gmail.com for further information.                      *
 *                                                                         *
 * If you have received a written license agreement or contract for        *
 * Covered Software stating terms other than these, you may choose to use  *
 * and redistribute Covered Software under those terms instead of these.   *
 *                                                                         *
 * Source is provided to this software because we believe users have a     *
 * right to know exactly what a program is going to do before they run it. *
 * This also allows you to audit the software for security holes.          *
 *                                                                         *
 * Source code also allows you to port DRAKVUF to new platforms, fix bugs, *
 * and add new features.  You are highly encouraged to submit your changes *
 * on https://github.com/tklengyel/drakvuf, or by other methods.           *
 * By sending these changes, it is understood (unless you specify          *
 * otherwise) that you are offering unlimited, non-exclusive right to      *
 * reuse, modify, and relicense the code.  DRAKVUF will always be          *
 * available Open Source, but this is important because the inability to   *
 * relicense code has caused devastating problems for other Free Software  *
 * projects (such as KDE and NASM).                                        *
 * To specify special license conditions of your contributions, just say   *
 * so when you send them.                                                  *
 *                                                                         *
 * This program is distributed in the hope that it will be useful, but     *
 * WITHOUT ANY WARRANTY; without even the implied warranty of              *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the DRAKVUF   *
 * license file for more details (it's in a COPYING file included with     *
 * DRAKVUF, and also available from                                        *
 * https://github.com/tklengyel/drakvuf/COPYING)                           *
 *                                                                         *
 ***************************************************************************/

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <glib.h>
#include <json-c/json.h>

#include "libdrakvuf.h"
#include "private.h"
#include "qmp.h"
#include "vmi.h"

/*
 * One connection to a QMP monitor of the device model, shared by everyone in this process. A monitor serves one
 * client at a time, so the monitor has to be ours alone: libxl connects to its own for every operation that needs
 * the device model and would wait for as long as we stay connected.
 *
 * A thread reads the socket. The response to a command goes to the thread that waits for it, found by the "id"
 * we put into the command, so commands may be sent from any thread and at any time. Events are queued for the
 * thread that runs drakvuf_loop() and reach their listeners from there, as any other event does.
 */
struct qmp_listener
{
    char* event;
    drakvuf_qmp_event_cb_t cb;
    void* data;
};

struct qmp
{
    int fd;
    int event_fd;        /* readable while events are queued, polled by drakvuf_loop() */
    GString* received;   /* bytes read and not parsed yet, only the reading thread uses it once it runs */
    GThread* reader;
    GSList* listeners;   /* only the thread that runs drakvuf_loop() touches them */

    GMutex send_lock;    /* one command on the wire at a time */

    GMutex lock;         /* the fields below */
    GCond answered;
    int64_t last_id;
    GHashTable* waiting; /* id of a command sent -> its response (json_object*), NULL until it arrives */
    GQueue events;       /* json_object* */
    bool closing;
    bool closed;         /* the reading thread is gone: nothing arrives any more */
};

static json_object* qmp_read_message(struct qmp* qmp)
{
    while (1)
    {
        const char* end = memchr(qmp->received->str, '\n', qmp->received->len);
        if (end)
        {
            size_t len = end - qmp->received->str + 1;
            json_object* message = json_tokener_parse(qmp->received->str);

            g_string_erase(qmp->received, 0, len);
            if (message)
                return message;
            continue;
        }

        char buf[4096];
        ssize_t got = recv(qmp->fd, buf, sizeof(buf), 0);
        if (got < 0 && EINTR == errno)
            continue;
        if (got <= 0)
            return NULL;

        g_string_append_len(qmp->received, buf, got);
    }
}

/* pass_fd (if not -1) goes along with the first bytes, as the monitor's getfd expects it */
static bool qmp_send(struct qmp* qmp, const char* text, int pass_fd)
{
    size_t len = strlen(text);

    while (len)
    {
        union
        {
            char buf[CMSG_SPACE(sizeof(int))];
            struct cmsghdr align;
        } control = { .buf = {0} };
        struct iovec iov = { .iov_base = (void*)text, .iov_len = len };
        struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };

        if (pass_fd >= 0)
        {
            msg.msg_control = control.buf;
            msg.msg_controllen = sizeof(control.buf);

            struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
            cmsg->cmsg_level = SOL_SOCKET;
            cmsg->cmsg_type = SCM_RIGHTS;
            cmsg->cmsg_len = CMSG_LEN(sizeof(int));
            memcpy(CMSG_DATA(cmsg), &pass_fd, sizeof(int));
        }

        ssize_t sent = sendmsg(qmp->fd, &msg, MSG_NOSIGNAL);
        if (sent < 0 && EINTR == errno)
            continue;
        if (sent <= 0)
            return false;

        text += sent;
        len -= sent;
        pass_fd = -1;
    }

    return true;
}

static gpointer qmp_reader_thread(gpointer data)
{
    struct qmp* qmp = (struct qmp*)data;
    json_object* message;

    while ((message = qmp_read_message(qmp)))
    {
        json_object* id = NULL;

        g_mutex_lock(&qmp->lock);
        if (json_object_object_get_ex(message, "event", NULL))
        {
            uint64_t one = 1;

            g_queue_push_tail(&qmp->events, message);
            message = NULL;
            if (write(qmp->event_fd, &one, sizeof(one)) != (ssize_t)sizeof(one))
                fprintf(stderr, "Failed to signal an event of the device model\n");
        }
        else if (json_object_object_get_ex(message, "id", &id) &&
            g_hash_table_contains(qmp->waiting, GSIZE_TO_POINTER(json_object_get_int64(id))))
        {
            g_hash_table_insert(qmp->waiting, GSIZE_TO_POINTER(json_object_get_int64(id)), message);
            message = NULL;
            g_cond_broadcast(&qmp->answered);
        }
        g_mutex_unlock(&qmp->lock);

        /* A response nobody waits for */
        if (message)
            json_object_put(message);
    }

    g_mutex_lock(&qmp->lock);
    if (!qmp->closing)
        fprintf(stderr, "The device model closed the QMP connection\n");
    qmp->closed = true;
    g_cond_broadcast(&qmp->answered);
    g_mutex_unlock(&qmp->lock);

    return NULL;
}

static void qmp_events_cb(int fd, void* data)
{
    drakvuf_t drakvuf = (drakvuf_t)data;
    struct qmp* qmp = drakvuf->qmp;
    uint64_t count;

    /* The last poll of a loop calls us with nothing pending as well: the descriptor does not block */
    if (read(fd, &count, sizeof(count)) < 0 && EAGAIN != errno)
        fprintf(stderr, "Failed to read the event counter of the device model\n");

    while (1)
    {
        g_mutex_lock(&qmp->lock);
        json_object* message = (json_object*)g_queue_pop_head(&qmp->events);
        g_mutex_unlock(&qmp->lock);
        if (!message)
            break;

        json_object* name = NULL;
        json_object* event_data = NULL;
        json_object_object_get_ex(message, "event", &name);
        json_object_object_get_ex(message, "data", &event_data);

        /* A listener may remove itself or another one */
        GSList* listeners = g_slist_copy(qmp->listeners);
        for (GSList* l = listeners; l; l = l->next)
        {
            const struct qmp_listener* listener = (const struct qmp_listener*)l->data;

            if (g_slist_find(qmp->listeners, listener) && !g_strcmp0(listener->event, json_object_get_string(name)))
                listener->cb(drakvuf, listener->event, event_data, listener->data);
        }
        g_slist_free(listeners);

        json_object_put(message);
    }
}

/* The monitor greets us and waits for qmp_capabilities before it takes commands */
static bool qmp_negotiate(struct qmp* qmp)
{
    struct timeval timeout = { .tv_sec = 5 };
    bool ret = false;

    /* The device model answers at once: do not hang on a monitor that has another client */
    if (setsockopt(qmp->fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
        return false;

    json_object* greeting = qmp_read_message(qmp);
    if (greeting && json_object_object_get_ex(greeting, "QMP", NULL) &&
        qmp_send(qmp, "{\"execute\":\"qmp_capabilities\"}", -1))
    {
        json_object* response = qmp_read_message(qmp);

        ret = response && json_object_object_get_ex(response, "return", NULL);
        if (response)
            json_object_put(response);
    }
    if (greeting)
        json_object_put(greeting);

    timeout.tv_sec = 0;
    if (setsockopt(qmp->fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
        return false;

    return ret;
}

static void qmp_free(struct qmp* qmp)
{
    GHashTableIter i;
    gpointer key, value;
    json_object* message;

    g_hash_table_iter_init(&i, qmp->waiting);
    while (g_hash_table_iter_next(&i, &key, &value))
    {
        if (value)
            json_object_put((json_object*)value);
    }
    g_hash_table_destroy(qmp->waiting);

    while ((message = (json_object*)g_queue_pop_head(&qmp->events)))
        json_object_put(message);

    for (GSList* l = qmp->listeners; l; l = l->next)
    {
        struct qmp_listener* listener = (struct qmp_listener*)l->data;

        g_free(listener->event);
        g_free(listener);
    }
    g_slist_free(qmp->listeners);

    if (qmp->event_fd >= 0)
        close(qmp->event_fd);
    if (qmp->fd >= 0)
        close(qmp->fd);
    g_string_free(qmp->received, TRUE);
    g_cond_clear(&qmp->answered);
    g_mutex_clear(&qmp->lock);
    g_mutex_clear(&qmp->send_lock);
    g_free(qmp);
}

bool qmp_connect(drakvuf_t drakvuf, const char* path)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };

    if (drakvuf->qmp || strlen(path) >= sizeof(addr.sun_path))
        return false;
    strcpy(addr.sun_path, path);

    struct qmp* qmp = (struct qmp*)g_try_malloc0(sizeof(struct qmp));
    if (!qmp)
        return false;

    g_mutex_init(&qmp->lock);
    g_mutex_init(&qmp->send_lock);
    g_cond_init(&qmp->answered);
    g_queue_init(&qmp->events);
    qmp->waiting = g_hash_table_new(g_direct_hash, g_direct_equal);
    qmp->received = g_string_new(NULL);
    qmp->event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    qmp->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (qmp->event_fd < 0 || qmp->fd < 0)
        goto err;

    if (connect(qmp->fd, (struct sockaddr*)&addr, sizeof(addr)) < 0)
    {
        fprintf(stderr, "Failed to connect to the QMP monitor of the device model at %s: %s\n", path, strerror(errno));
        goto err;
    }

    if (!qmp_negotiate(qmp))
    {
        fprintf(stderr, "The QMP monitor of the device model at %s did not greet us: is another client connected?\n", path);
        goto err;
    }

    qmp->reader = g_thread_try_new("drakvuf-qmp", qmp_reader_thread, qmp, NULL);
    if (!qmp->reader)
        goto err;

    drakvuf->qmp = qmp;
    drakvuf_event_fd_add(drakvuf, qmp->event_fd, qmp_events_cb, drakvuf);

    PRINT_DEBUG("Connected to the QMP monitor of the device model at %s\n", path);
    return true;

err:
    qmp_free(qmp);
    return false;
}

void qmp_close(drakvuf_t drakvuf)
{
    struct qmp* qmp = drakvuf->qmp;

    if (!qmp)
        return;

    g_mutex_lock(&qmp->lock);
    qmp->closing = true;
    g_mutex_unlock(&qmp->lock);

    /* Wakes the reading thread */
    shutdown(qmp->fd, SHUT_RDWR);
    g_thread_join(qmp->reader);

    drakvuf_event_fd_remove(drakvuf, qmp->event_fd);
    drakvuf->qmp = NULL;
    qmp_free(qmp);
}

bool drakvuf_qmp_connect(drakvuf_t drakvuf, const char* path)
{
    if (!qmp_connect(drakvuf, path))
        return false;

    /* Not having it is no failure: the device model may not offer it */
    drakvuf_lock_and_get_vmi(drakvuf);
    dm_write_start(drakvuf);
    drakvuf_release_vmi(drakvuf);

    return true;
}

bool drakvuf_qmp_is_connected(drakvuf_t drakvuf)
{
    return drakvuf->qmp != NULL;
}

bool drakvuf_qmp_execute(drakvuf_t drakvuf, json_object* command, json_object** response)
{
    return qmp_execute_fd(drakvuf, command, -1, response);
}

bool qmp_execute_fd(drakvuf_t drakvuf, json_object* command, int pass_fd, json_object** response)
{
    struct qmp* qmp = drakvuf->qmp;
    json_object* answer = NULL;

    if (response)
        *response = NULL;
    if (!qmp || !command || !json_object_is_type(command, json_type_object))
        return false;

    g_mutex_lock(&qmp->lock);
    int64_t id = ++qmp->last_id;
    g_hash_table_insert(qmp->waiting, GSIZE_TO_POINTER(id), NULL);
    g_mutex_unlock(&qmp->lock);

    /* The response is found by the id, which is in the command only while it is sent */
    json_object_object_add(command, "id", json_object_new_int64(id));

    g_mutex_lock(&qmp->send_lock);
    bool sent = qmp_send(qmp, json_object_to_json_string_ext(command, JSON_C_TO_STRING_PLAIN), pass_fd);
    g_mutex_unlock(&qmp->send_lock);
    json_object_object_del(command, "id");

    g_mutex_lock(&qmp->lock);
    while (sent && !qmp->closed && !(answer = (json_object*)g_hash_table_lookup(qmp->waiting, GSIZE_TO_POINTER(id))))
        g_cond_wait(&qmp->answered, &qmp->lock);
    g_hash_table_remove(qmp->waiting, GSIZE_TO_POINTER(id));
    g_mutex_unlock(&qmp->lock);

    if (!answer)
        return false;

    if (response)
        *response = answer;
    else
        json_object_put(answer);

    return true;
}

void drakvuf_qmp_add_event_listener(drakvuf_t drakvuf, const char* event, drakvuf_qmp_event_cb_t cb, void* data)
{
    struct qmp* qmp = drakvuf->qmp;

    if (!qmp)
        return;

    struct qmp_listener* listener = (struct qmp_listener*)g_malloc0(sizeof(struct qmp_listener));
    listener->event = g_strdup(event);
    listener->cb = cb;
    listener->data = data;
    qmp->listeners = g_slist_prepend(qmp->listeners, listener);
}

void drakvuf_qmp_remove_event_listener(drakvuf_t drakvuf, drakvuf_qmp_event_cb_t cb, void* data)
{
    struct qmp* qmp = drakvuf->qmp;

    if (!qmp)
        return;

    for (GSList* l = qmp->listeners; l; l = l->next)
    {
        struct qmp_listener* listener = (struct qmp_listener*)l->data;

        if (listener->cb == cb && listener->data == data)
        {
            qmp->listeners = g_slist_delete_link(qmp->listeners, l);
            g_free(listener->event);
            g_free(listener);
            return;
        }
    }
}

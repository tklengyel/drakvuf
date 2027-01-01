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

#include <arpa/inet.h>
#include <inttypes.h>
#include <string>
#include <vector>

#include "plugins/output_format.h"
#include "macos.h"

/* <sys/socket.h> of xnu: the address families differ from Linux's past AF_INET */
#define MACOS_AF_UNIX   1
#define MACOS_AF_INET   2
#define MACOS_AF_INET6  30

#define MACOS_SOCK_STREAM 1
#define MACOS_SOCK_DGRAM  2

#define MACOS_IPPROTO_TCP 6
#define MACOS_IPPROTO_UDP 17

/* The largest socket address: sa_len is a byte, and a local path may be longer than sun_path */
#define MACOS_SOCKADDR_MAX 256

/* DNS and multicast DNS */
#define MACOS_PORT_DNS  53
#define MACOS_PORT_MDNS 5353
#define MACOS_DNS_HEADER 12
#define MACOS_DNS_MAX 512

bool macos_socketmon::read_kernel(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr, void* value, size_t size)
{
    if (!addr)
        return false;

    auto vmi = vmi_lock_guard(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = addr
    );

    return VMI_SUCCESS == vmi_read(vmi, &ctx, size, value, nullptr);
}

addr_t macos_socketmon::read_pointer(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr)
{
    addr_t value = 0;
    return this->read_kernel(drakvuf, info, addr, &value, sizeof(value)) ? value : 0;
}

/* so->so_proto->pr_domain->dom_family */
int macos_socketmon::socket_family(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t socket)
{
    int32_t family = 0;
    addr_t proto = this->read_pointer(drakvuf, info, socket + this->socket_so_proto);
    addr_t domain = proto ? this->read_pointer(drakvuf, info, proto + this->protosw_pr_domain) : 0;

    if (!domain || !this->read_kernel(drakvuf, info, domain + this->domain_dom_family, &family, sizeof(family)))
        return 0;
    return family;
}

static std::string family_name(int family)
{
    switch (family)
    {
        case MACOS_AF_INET:
            return "AF_INET";
        case MACOS_AF_INET6:
            return "AF_INET6";
        case MACOS_AF_UNIX:
            return "AF_UNIX";
        default:
            return std::to_string(family);
    }
}

/* TCP or UDP; for a local socket, its type */
static std::string protocol_name(int family, int16_t type, uint16_t protocol)
{
    if (protocol == MACOS_IPPROTO_TCP)
        return "TCP";
    if (protocol == MACOS_IPPROTO_UDP)
        return "UDP";
    if (family != MACOS_AF_UNIX)
        return std::to_string(protocol);
    if (type == MACOS_SOCK_STREAM)
        return "STREAM";
    return type == MACOS_SOCK_DGRAM ? "DGRAM" : std::to_string(type);
}

void macos_socketmon::describe_socket(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t socket, fields_t& fields)
{
    int16_t type = 0;
    uint16_t protocol = 0;
    int family = this->socket_family(drakvuf, info, socket);

    this->read_kernel(drakvuf, info, socket + this->socket_so_type, &type, sizeof(type));
    this->read_kernel(drakvuf, info, socket + this->socket_so_protocol, &protocol, sizeof(protocol));

    fields.emplace_back("Family", family_name(family));
    fields.emplace_back("Protocol", protocol_name(family, type, protocol));

    // The port the socket is bound to, for the internet families: so->so_pcb is a struct inpcb
    if (family == MACOS_AF_INET || family == MACOS_AF_INET6)
    {
        addr_t pcb = this->read_pointer(drakvuf, info, socket + this->socket_so_pcb);
        uint16_t port = 0;
        if (pcb && this->read_kernel(drakvuf, info, pcb + this->inpcb_inp_lport, &port, sizeof(port)) && port)
            fields.emplace_back("LocalPort", std::to_string(ntohs(port)));
    }
}

/*
 * struct sockaddr { uint8_t sa_len; uint8_t sa_family; char sa_data[]; }, in kernel memory:
 *   sockaddr_in  { len, family, in_port_t sin_port, struct in_addr sin_addr }
 *   sockaddr_in6 { len, family, in_port_t sin6_port, uint32_t sin6_flowinfo, struct in6_addr sin6_addr, ... }
 *   sockaddr_un  { len, family, char sun_path[104] }
 */
bool macos_socketmon::describe_address(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t sockaddr, const char* prefix,
    fields_t& fields, uint16_t* port)
{
    uint8_t header[2] = { 0 };
    uint8_t raw[MACOS_SOCKADDR_MAX] = { 0 };
    char text[INET6_ADDRSTRLEN] = { 0 };

    if (!sockaddr || !this->read_kernel(drakvuf, info, sockaddr, header, sizeof(header)))
        return false;

    size_t len = header[0];
    if (len < sizeof(header) || len > sizeof(raw) || !this->read_kernel(drakvuf, info, sockaddr, raw, len))
        return false;

    std::string name = prefix;
    uint16_t value = 0;

    switch (raw[1])
    {
        case MACOS_AF_INET:
            if (len < 8 || !inet_ntop(AF_INET, raw + 4, text, sizeof(text)))
                return false;
            memcpy(&value, raw + 2, sizeof(value));
            fields.emplace_back(name + "Address", text);
            fields.emplace_back(name + "Port", std::to_string(ntohs(value)));
            break;
        case MACOS_AF_INET6:
            if (len < 24 || !inet_ntop(AF_INET6, raw + 8, text, sizeof(text)))
                return false;
            memcpy(&value, raw + 2, sizeof(value));
            fields.emplace_back(name + "Address", text);
            fields.emplace_back(name + "Port", std::to_string(ntohs(value)));
            break;
        case MACOS_AF_UNIX:
            fields.emplace_back(name + "Path", std::string((const char*)raw + 2, strnlen((const char*)raw + 2, len - 2)));
            break;
        default:
            fields.emplace_back(name + "Family", std::to_string(raw[1]));
            break;
    }

    if (port)
        *port = ntohs(value);
    return true;
}

/*
 * The name asked for in a DNS message about to be sent: the first buffer of the uio holds the
 * message, in the memory of the sender. After the 12-byte header comes the question, a sequence
 * of labels each preceded by its length.
 *   struct uio { union { struct user_iovec* uiovp; ... } uio_iovs; ... }, struct user_iovec { iov_base, iov_len }
 */
std::string macos_socketmon::dns_question(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t uio)
{
    std::string name;
    uint64_t iov[2] = { 0 };
    uint8_t message[MACOS_DNS_MAX] = { 0 };

    addr_t iovs = uio ? this->read_pointer(drakvuf, info, uio + this->uio_uio_iovs) : 0;
    if (!iovs || !this->read_kernel(drakvuf, info, iovs, iov, sizeof(iov)))
        return name;

    size_t len = iov[1] < sizeof(message) ? iov[1] : sizeof(message);
    if (len <= MACOS_DNS_HEADER || !this->read_kernel(drakvuf, info, iov[0], message, len))
        return name;

    // QDCOUNT: no question, nothing to report
    if (!message[4] && !message[5])
        return name;

    for (size_t pos = MACOS_DNS_HEADER; pos < len; )
    {
        size_t label = message[pos++];
        if (!label)
            return name;
        // A question does not use compression, and a label is at most 63 bytes
        if (label > 63 || pos + label > len)
            break;
        if (!name.empty())
            name += ".";
        for (size_t i = 0; i < label; i++)
        {
            char c = (char)message[pos + i];
            name += (c > 0x20 && c < 0x7f) ? c : '?';
        }
        pos += label;
    }

    return std::string();
}

void macos_socketmon::print_info(drakvuf_t drakvuf, drakvuf_trap_info_t* info, const fields_t& fields)
{
    std::vector<std::pair<std::string, fmt::Aarg>> extra_args;
    for (const auto& field : fields)
        extra_args.emplace_back(keyval(field.first.c_str(), fmt::Estr(field.second)));

    fmt::print(this->m_output_format, "socketmon", drakvuf, info, std::move(extra_args));
}

event_response_t macos_socketmon::connect_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int soconnectlock(struct socket *so, struct sockaddr *nam, int dolock)
    */
    fields_t fields;
    this->describe_socket(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 1), fields);
    this->describe_address(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 2), "Remote", fields, nullptr);
    this->print_info(drakvuf, info, fields);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_socketmon::connectx_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int soconnectxlocked(struct socket *so, struct sockaddr *src, struct sockaddr *dst, struct proc *p, uint32_t ifscope,
        sae_associd_t aid, sae_connid_t *pcid, uint32_t flags, void *arg, uint32_t arglen, uio_t auio, user_ssize_t *bytes_written)
    */
    fields_t fields;
    this->describe_socket(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 1), fields);
    this->describe_address(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 2), "Local", fields, nullptr);
    this->describe_address(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 3), "Remote", fields, nullptr);
    this->print_info(drakvuf, info, fields);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_socketmon::bind_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int sobindlock(struct socket *so, struct sockaddr *nam, int dolock)
    */
    fields_t fields;
    this->describe_socket(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 1), fields);
    this->describe_address(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 2), "Local", fields, nullptr);
    this->print_info(drakvuf, info, fields);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_socketmon::listen_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int solisten(struct socket *so, int backlog)
    */
    fields_t fields;
    this->describe_socket(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 1), fields);
    fields.emplace_back("Backlog", std::to_string((int)drakvuf_get_function_argument(drakvuf, info, 2)));
    this->print_info(drakvuf, info, fields);
    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_socketmon::accept_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int soacceptlock(struct socket *so, struct sockaddr **nam, int dolock)

    so is the new socket of the accepted connection; the peer's address is allocated by the
    function and only known when it returns.
    */
    auto hook = this->createReturnHook<macos_accept_data>(info, &macos_socketmon::accept_ret_cb, info->trap->name);
    if (!hook)
        return VMI_EVENT_RESPONSE_NONE;

    auto params = libhook::GetTrapParams<macos_accept_data>(hook->trap_);
    params->setResultCallParams(drakvuf, info);
    params->socket = drakvuf_get_function_argument(drakvuf, info, 1);
    params->name = drakvuf_get_function_argument(drakvuf, info, 2);

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks[hookID] = std::move(hook);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_socketmon::accept_ret_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    auto params = libhook::GetTrapParams<macos_accept_data>(info);
    if (!params->verifyResultCallParams(drakvuf, info))
        return VMI_EVENT_RESPONSE_NONE;

    if (!(int)info->regs->rax)
    {
        fields_t fields;
        this->describe_socket(drakvuf, info, params->socket, fields);
        this->describe_address(drakvuf, info, this->read_pointer(drakvuf, info, params->name), "Remote", fields, nullptr);
        this->print_info(drakvuf, info, fields);
    }

    auto hookID = make_hook_id(info, params->target_rsp);
    this->ret_hooks.erase(hookID);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t macos_socketmon::send_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    /*
    int sosend(struct socket *so, struct sockaddr *addr, struct uio *uio, struct mbuf *top, struct mbuf *control, int flags)

    Called for everything written to a socket, which is far too much to report. Only two cases
    are: data sent to an explicit address, and DNS questions, sent to port 53 or 5353 whether the
    address is given here or the socket is connected.
    */
    addr_t socket = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t addr = drakvuf_get_function_argument(drakvuf, info, 2);
    uint16_t protocol = 0;
    uint16_t port = 0;

    // The protocol is a number of the family: 17 is UDP in the two of IP only
    int family = this->socket_family(drakvuf, info, socket);
    if (family == MACOS_AF_INET || family == MACOS_AF_INET6)
        this->read_kernel(drakvuf, info, socket + this->socket_so_protocol, &protocol, sizeof(protocol));

    if (!addr)
    {
        // A connected socket: only UDP ones can carry a DNS question as a single message
        if (protocol != MACOS_IPPROTO_UDP)
            return VMI_EVENT_RESPONSE_NONE;

        addr_t pcb = this->read_pointer(drakvuf, info, socket + this->socket_so_pcb);
        if (!pcb || !this->read_kernel(drakvuf, info, pcb + this->inpcb_inp_fport, &port, sizeof(port)))
            return VMI_EVENT_RESPONSE_NONE;

        port = ntohs(port);
        if (port != MACOS_PORT_DNS && port != MACOS_PORT_MDNS)
            return VMI_EVENT_RESPONSE_NONE;
    }

    fields_t fields;
    this->describe_socket(drakvuf, info, socket, fields);
    if (addr)
        this->describe_address(drakvuf, info, addr, "Remote", fields, &port);
    else
        fields.emplace_back("RemotePort", std::to_string(port));

    if (protocol == MACOS_IPPROTO_UDP && (port == MACOS_PORT_DNS || port == MACOS_PORT_MDNS))
    {
        std::string name = this->dns_question(drakvuf, info, drakvuf_get_function_argument(drakvuf, info, 3));
        if (!name.empty())
            fields.emplace_back("DnsName", name);
    }

    this->print_info(drakvuf, info, fields);
    return VMI_EVENT_RESPONSE_NONE;
}

macos_socketmon::macos_socketmon(drakvuf_t drakvuf, output_format_t output)
    : pluginex(drakvuf, output)
    , socket_so_type(), socket_so_protocol(), socket_so_pcb(), socket_so_proto(), protosw_pr_domain(), domain_dom_family()
    , inpcb_inp_lport(), inpcb_inp_fport(), uio_uio_iovs()
{
    const struct
    {
        const char* structure;
        const char* member;
        addr_t* offset;
    } members[] =
    {
        { "socket", "so_type", &this->socket_so_type },
        { "socket", "so_protocol", &this->socket_so_protocol },
        { "socket", "so_pcb", &this->socket_so_pcb },
        { "socket", "so_proto", &this->socket_so_proto },
        { "protosw", "pr_domain", &this->protosw_pr_domain },
        { "domain", "dom_family", &this->domain_dom_family },
        { "inpcb", "inp_lport", &this->inpcb_inp_lport },
        { "inpcb", "inp_fport", &this->inpcb_inp_fport },
        { "uio", "uio_iovs", &this->uio_uio_iovs },
    };

    for (const auto& member : members)
    {
        if (!drakvuf_get_kernel_struct_member_rva(drakvuf, member.structure, member.member, member.offset))
        {
            PRINT_DEBUG("[SOCKETMON] The profile lacks %s.%s\n", member.structure, member.member);
            throw -1;
        }
    }

    const struct
    {
        std::unique_ptr<libhook::SyscallHook>* hook;
        const char* function;
        event_response_t (macos_socketmon::*callback)(drakvuf_t, drakvuf_trap_info_t*);
    } hooks[] =
    {
        { &this->connect_hook, "soconnectlock", &macos_socketmon::connect_cb },
        { &this->connectx_hook, "soconnectxlocked", &macos_socketmon::connectx_cb },
        { &this->bind_hook, "sobindlock", &macos_socketmon::bind_cb },
        { &this->listen_hook, "solisten", &macos_socketmon::listen_cb },
        { &this->accept_hook, "soacceptlock", &macos_socketmon::accept_cb },
        { &this->send_hook, "sosend", &macos_socketmon::send_cb },
    };

    for (const auto& hook : hooks)
    {
        *hook.hook = createSyscallHook(hook.function, hook.callback);
        if (!*hook.hook)
            PRINT_DEBUG("[SOCKETMON] Failed to hook %s\n", hook.function);
    }
}

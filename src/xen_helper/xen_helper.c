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

#include <config.h>
#include <stdlib.h>
#include <glib.h>
#include <sys/mman.h>

#include "private.h"
#include "xen_helper.h"

#ifndef XEN_ALTP2M_external
#define XEN_ALTP2M_external 2
#endif

#define UNUSED(x) (void)(x)

bool xen_init_interface(xen_interface_t** xen)
{
    xen_interface_t* _xen = (xen_interface_t*)g_try_malloc0(sizeof(xen_interface_t));

    if ( !_xen )
    {
        *xen = NULL;
        return false;
    }

    _xen->xlw.xc_handle = dlopen ("libxenctrl.so", RTLD_NOW | RTLD_GLOBAL);

    if ( !_xen->xlw.xc_handle )
        goto err;

    for (unsigned int i=0; i<sizeof(xc_functions)/sizeof(char*); i++)
    {
        if ( !(_xen->xlw.p[i] = dlsym(_xen->xlw.xc_handle, xc_functions[i])) )
            goto err;
    }

    _xen->xc = _xen->xlw.xc_interface_open(0, 0, 0);

    if (!_xen->xc)
    {
        fprintf(stderr, "xc_interface_open() failed!\n");
        goto err;
    }

    _xen->xlw.xtl_handle = dlopen ("libxentoollog.so", RTLD_NOW | RTLD_GLOBAL);
    if ( !_xen->xlw.xtl_handle )
        goto err;

    _xen->xlw.xtl_createlogger_stdiostream = dlsym(_xen->xlw.xtl_handle, "xtl_createlogger_stdiostream");
    _xen->xlw.xtl_logger_destroy = dlsym(_xen->xlw.xtl_handle, "xtl_logger_destroy");
    if (!_xen->xlw.xtl_createlogger_stdiostream || !_xen->xlw.xtl_logger_destroy)
        goto err;

    _xen->xl_logger = (xentoollog_logger*) _xen->xlw.xtl_createlogger_stdiostream(stderr, XTL_PROGRESS, 0);

    if (!_xen->xl_logger)
        goto err;

    _xen->xlw.xl_handle = dlopen ("libxenlight.so", RTLD_NOW | RTLD_GLOBAL);
    if ( !_xen->xlw.xl_handle )
        goto err;

    _xen->xlw.libxl_ctx_alloc = dlsym(_xen->xlw.xl_handle, "libxl_ctx_alloc");
    _xen->xlw.libxl_ctx_free = dlsym(_xen->xlw.xl_handle, "libxl_ctx_free");
    _xen->xlw.libxl_name_to_domid = dlsym(_xen->xlw.xl_handle, "libxl_name_to_domid");
    _xen->xlw.libxl_domid_to_name = dlsym(_xen->xlw.xl_handle, "libxl_domid_to_name");
    _xen->xlw.libxl_qemu_monitor_command = dlsym(_xen->xlw.xl_handle, "libxl_qemu_monitor_command");
    if (!_xen->xlw.libxl_ctx_alloc || !_xen->xlw.libxl_ctx_free ||
        !_xen->xlw.libxl_name_to_domid || !_xen->xlw.libxl_domid_to_name ||
        !_xen->xlw.libxl_qemu_monitor_command)
        goto err;

    if (_xen->xlw.libxl_ctx_alloc(&_xen->xl_ctx, LIBXL_VERSION, 0, _xen->xl_logger))
    {
        fprintf(stderr, "libxl_ctx_alloc() failed!\n");
        goto err;
    }

    _xen->evtchn = _xen->xlw.xc_evtchn_open(NULL, 0);
    if (!_xen->evtchn)
    {
        printf("xc_evtchn_open() could not build event channel!\n");
        goto err;
    }
    _xen->evtchn_fd = _xen->xlw.xc_evtchn_fd(_xen->evtchn);

#ifdef ENABLE_IPT
    _xen->xlw.xfm_handle = dlopen ("libxenforeignmemory.so", RTLD_NOW | RTLD_GLOBAL);
    if ( !_xen->xlw.xfm_handle )
        goto err;

    _xen->xlw.xenforeignmemory_open = dlsym(_xen->xlw.xfm_handle, "xenforeignmemory_open");
    _xen->xlw.xenforeignmemory_close = dlsym(_xen->xlw.xfm_handle, "xenforeignmemory_close");
    _xen->xlw.xenforeignmemory_resource_size = dlsym(_xen->xlw.xfm_handle, "xenforeignmemory_resource_size");
    _xen->xlw.xenforeignmemory_map_resource = dlsym(_xen->xlw.xfm_handle, "xenforeignmemory_map_resource");
    _xen->xlw.xenforeignmemory_unmap_resource = dlsym(_xen->xlw.xfm_handle, "xenforeignmemory_unmap_resource");
    if (!_xen->xlw.xenforeignmemory_open || !_xen->xlw.xenforeignmemory_close ||
        !_xen->xlw.xenforeignmemory_resource_size || !_xen->xlw.xenforeignmemory_map_resource ||
        !_xen->xlw.xenforeignmemory_unmap_resource)
        goto err;
    _xen->fmem = _xen->xlw.xenforeignmemory_open(0, 0);

    if ( !_xen->fmem )
        goto err;
#endif

    *xen = _xen;
    return true;

err:
    xen_free_interface(_xen);
    *xen = NULL;
    return false;
}

void xen_free_interface(xen_interface_t* xen)
{
    if (xen)
    {
        if (xen->xl_ctx)
            xen->xlw.libxl_ctx_free(xen->xl_ctx);
        if (xen->xl_logger)
            xen->xlw.xtl_logger_destroy(xen->xl_logger);
        //if (xen->xsh) xs_close(xen->xsh);
        if (xen->xc)
            xen->xlw.xc_interface_close(xen->xc);
        if (xen->evtchn)
            xen->xlw.xc_evtchn_close(xen->evtchn);
        if (xen->fmem)
            xen->xlw.xenforeignmemory_close(xen->fmem);
        if ( xen->xlw.xc_handle )
            dlclose(xen->xlw.xc_handle);
        if ( xen->xlw.xtl_handle )
            dlclose(xen->xlw.xtl_handle);
        if ( xen->xlw.xl_handle )
            dlclose(xen->xlw.xl_handle);
        if ( xen->xlw.xfm_handle )
            dlclose(xen->xlw.xfm_handle);
        g_free(xen);
    }
}

xc_evtchn* xen_get_evtchn(xen_interface_t* xen)
{
    return xen->evtchn;
}

int xen_get_evtchn_fd(xen_interface_t* xen)
{
    return xen->evtchn_fd;
}

bool xen_get_dom_info(xen_interface_t* xen, const char* input, domid_t* domID,
    char** name)
{
    uint32_t _domID;
    char* _name = NULL;
    char* endptr = NULL;

    errno = 0;
    _domID = strtol(input, &endptr, 10);

    if (errno || !endptr || (endptr && *endptr))
        _domID = ~0U;

    if (_domID == ~0U)
    {
        int rc = xen->xlw.libxl_name_to_domid(xen->xl_ctx, input, &_domID);
        if (rc < 0)
        {
            printf("Domain is not running, failed to get domID from name!\n");
            return false;
        }

        _name = strdup(input);
    }
    else
    {
        xc_domaininfo_t info = { 0 };

        if (1 == xen->xlw.xc_domain_getinfolist(xen->xc, _domID, 1, &info)
            && info.domain == _domID)
        {
            _name = xen->xlw.libxl_domid_to_name(xen->xl_ctx, _domID);
        }
        else
        {
            _domID = ~0;
        }
    }

    *name = _name;
    *domID = (domid_t)_domID;

    return true;
}

uint64_t xen_get_maxmemkb(xen_interface_t* xen, domid_t domID)
{
    xc_domaininfo_t info = { 0 };

    if (1 == xen->xlw.xc_domain_getinfolist(xen->xc, domID, 1, &info) && info.domain == domID)
        return info.max_pages << (XC_PAGE_SHIFT-10);

    return 0;
}

bool xen_set_maxmemkb(xen_interface_t* xen, domid_t domID, uint64_t mem)
{
    return xen->xlw.xc_domain_setmaxmem(xen->xc, domID, mem) == 0;
}

xen_domain_state_t xen_get_domain_state(xen_interface_t* xen, domid_t domID, int* shutdown_reason)
{
    xc_domaininfo_t info = { 0 };

    if (1 != xen->xlw.xc_domain_getinfolist(xen->xc, domID, 1, &info) || info.domain != domID || (info.flags & XEN_DOMINF_dying))
        return XEN_DOMAIN_GONE;

    if (info.flags & XEN_DOMINF_shutdown)
    {
        *shutdown_reason = (info.flags >> XEN_DOMINF_shutdownshift) & XEN_DOMINF_shutdownmask;
        return XEN_DOMAIN_SHUTDOWN;
    }

    return XEN_DOMAIN_RUNNING;
}

/* Increments Xen's pause count if paused */
bool xen_pause(xen_interface_t* xen, domid_t domID)
{
    int rc = xen->xlw.xc_domain_pause(xen->xc, domID);
    if (rc < 0)
        return false;

    return true;
}

/* Decrements Xen's pause count and only resumes when it reaches 0 */
void xen_resume(xen_interface_t* xen, domid_t domID)
{
    xen->xlw.xc_domain_unpause(xen->xc, domID);
}

void xen_force_resume(xen_interface_t* xen, domid_t domID)
{
    do
    {
        xc_domaininfo_t info = {0};

        if (1 == xen->xlw.xc_domain_getinfolist(xen->xc, domID, 1, &info) && info.domain == domID && (info.flags & XEN_DOMINF_paused))
            xen->xlw.xc_domain_unpause(xen->xc, domID);
        else
            break;

    } while (1);
}

/* Sends a Qemu monitor command (HMP-flavour) by utilizing libxl */
int xen_send_qemu_monitor_command(xen_interface_t* xen, domid_t domID, const char* command_line, char** output)
{
    /* Checks, if qemu monitor is available */
    if (!LIBXL_HAVE_QEMU_MONITOR_COMMAND)
    {
        fprintf(stderr, "Qemu monitor commands are not available in libxl\n");
        return -1;
    }

    /* Performs only synchronous calling by setting libxl_asyncop_how to NULL for now */
    return xen->xlw.libxl_qemu_monitor_command(xen->xl_ctx, (uint32_t) domID, command_line, output, NULL);
}

bool xen_set_altp2m_params(xen_interface_t* xen, domid_t domID)
{
    uint64_t param_altp2m;

    int rc = xen->xlw.xc_hvm_param_get(xen->xc, domID, HVM_PARAM_ALTP2M, &param_altp2m);
    if (rc < 0)
    {
        fprintf(stderr, "Failed to get HVM_PARAM_ALTP2M, RC: %i\n", rc);
        return false;
    }

    if (param_altp2m != XEN_ALTP2M_external)
    {
        rc = xen->xlw.xc_hvm_param_set(xen->xc, domID, HVM_PARAM_ALTP2M, XEN_ALTP2M_external);
        if (rc < 0)
        {
            fprintf(stderr, "Failed to set HVM_PARAM_ALTP2M, RC: %i\n", rc);
            return false;
        }
    }

    return true;
}

int xen_version(void)
{
    FILE* fp = fopen("/sys/hypervisor/version/minor", "r");
    char* line = NULL;
    size_t len = 0;
    int version = 0;

    if (fp)
    {
        if (getline(&line, &len, fp) != -1 && line && len)
            version = atoi(line);
        fclose(fp);
    }

    free(line);

    return version;
}

bool xen_get_vcpu_ctx(xen_interface_t* xen, domid_t domID, unsigned int vcpu, vcpu_guest_context_any_t* ctx)
{
    return xen->xlw.xc_vcpu_getcontext(xen->xc, domID, vcpu, ctx) == 0;
}

bool xen_set_vcpu_ctx(xen_interface_t* xen, domid_t domID, unsigned int vcpu, vcpu_guest_context_any_t* ctx)
{
    return xen->xlw.xc_vcpu_setcontext(xen->xc, domID, vcpu, ctx) == 0;
}

bool xen_decrease_reservation(xen_interface_t* xen, domid_t domID, xen_pfn_t* r)
{
    return xen->xlw.xc_domain_decrease_reservation_exact(xen->xc, domID, 1, 0, r) == 0;
}

bool xen_populate_physmap(xen_interface_t* xen, domid_t domID, xen_pfn_t* r)
{
    return xen->xlw.xc_domain_populate_physmap_exact(xen->xc, domID, 1, 0, 0, r) == 0;
}

#ifdef ENABLE_IPT
bool xen_enable_ipt(xen_interface_t* xen, domid_t domID, unsigned int vcpu, ipt_state_t* ipt_state)
{
    int rc;

    rc = xen->xlw.xenforeignmemory_resource_size(
            xen->fmem, domID, XENMEM_resource_vmtrace_buf, vcpu, &ipt_state->size);
    if (rc)
    {
        fprintf(stderr, "Failed to get trace buffer size\n");
        return false;
    }

    ipt_state->fres = xen->xlw.xenforeignmemory_map_resource(
            xen->fmem, domID, XENMEM_resource_vmtrace_buf,
            /* vcpu: */ vcpu,
            /* frame: */ 0,
            /* num_frames: */ ipt_state->size >> XC_PAGE_SHIFT,
            (void**)&ipt_state->buf,
            PROT_READ, 0);

    if (!ipt_state->buf)
    {
        fprintf(stderr, "Failed to map trace buffer\n");
        return false;
    }

    rc = xen->xlw.xc_vmtrace_reset_and_enable(xen->xc, domID, vcpu);

    if (rc)
    {
        fprintf(stderr, "Failed to enable tracing\n");
        goto unmap;
    }

    return true;

unmap:
    xen->xlw.xenforeignmemory_unmap_resource(xen->fmem, ipt_state->fres);
    return false;
}

bool xen_get_ipt_offset(xen_interface_t* xen, domid_t domID, unsigned int vcpu, ipt_state_t* ipt_state)
{
    uint64_t offset;
    int rc;

    rc = xen->xlw.xc_vmtrace_output_position(xen->xc, domID, vcpu, &offset);

    if (rc == ENODATA)
    {
        fprintf(stderr, "xc_vmtrace_output_position returned ENODATA\n");
        ipt_state->last_offset = ipt_state->offset;
        return true;
    }
    else if (rc)
    {
        fprintf(stderr, "xc_vmtrace_output_position failed: %d\n", rc);
        return false;
    }

    ipt_state->last_offset = ipt_state->offset;
    ipt_state->offset = offset;
    return true;
}

bool xen_set_ipt_option(xen_interface_t* xen, domid_t domID, unsigned int vcpu, uint64_t key, uint64_t value)
{
    return xen->xlw.xc_vmtrace_set_option(xen->xc, domID, vcpu, key, value) == 0;
}

bool xen_get_ipt_option(xen_interface_t* xen, domid_t domID, unsigned int vcpu, uint64_t key, uint64_t* value)
{
    return xen->xlw.xc_vmtrace_get_option(xen->xc, domID, vcpu, key, value) == 0;
}

bool xen_disable_ipt(xen_interface_t* xen, domid_t domID, unsigned int vcpu, ipt_state_t* ipt_state)
{
    int rc = xen->xlw.xenforeignmemory_unmap_resource(xen->fmem, ipt_state->fres);

    if (rc)
    {
        fprintf(stderr, "Failed to unmap resource\n");
        return false;
    }

    rc = xen->xlw.xc_vmtrace_disable(xen->xc, domID, vcpu);

    if (rc)
    {
        fprintf(stderr, "Failed to disable tracing\n");
        return false;
    }

    return true;
}
#else
bool xen_enable_ipt(xen_interface_t* xen, domid_t domID, unsigned int vcpu, ipt_state_t* ipt_state)
{
    UNUSED(xen);
    UNUSED(domID);
    UNUSED(vcpu);
    UNUSED(ipt_state);
    return false;
}

bool xen_get_ipt_offset(xen_interface_t* xen, domid_t domID, unsigned int vcpu, ipt_state_t* ipt_state)
{
    UNUSED(xen);
    UNUSED(domID);
    UNUSED(vcpu);
    UNUSED(ipt_state);
    return false;
}

bool xen_set_ipt_option(xen_interface_t* xen, domid_t domID, unsigned int vcpu, uint64_t key, uint64_t value)
{
    UNUSED(xen);
    UNUSED(domID);
    UNUSED(vcpu);
    UNUSED(key);
    UNUSED(value);
    return false;
}

bool xen_get_ipt_option(xen_interface_t* xen, domid_t domID, unsigned int vcpu, uint64_t key, uint64_t* value)
{
    UNUSED(xen);
    UNUSED(domID);
    UNUSED(vcpu);
    UNUSED(key);
    UNUSED(value);
    return false;
}

bool xen_disable_ipt(xen_interface_t* xen, domid_t domID, unsigned int vcpu, ipt_state_t* ipt_state)
{
    UNUSED(xen);
    UNUSED(domID);
    UNUSED(vcpu);
    UNUSED(ipt_state);
    return false;
}
#endif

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
#include <libhook/hooks/return.hpp>

#include <glib.h>

namespace libhook
{

// The end of the user half of the address space with 4-level paging
constexpr addr_t USER_SPACE_END_IA32E = 0x800000000000ULL;

// Does a paging entry map its range as user and, where paging has NX, executable
static bool is_user_exec_entry(page_mode_t pm, addr_t entry)
{
    return VMI_GET_BIT(entry, 2) && (pm == VMI_PM_LEGACY || !VMI_GET_BIT(entry, 63));
}

// Are all entries of the page walk that map the page user entries and, where paging has NX, executable
static bool is_user_code_page(page_mode_t pm, const page_info_t& page)
{
    switch (pm)
    {
        case VMI_PM_IA32E:
            return is_user_exec_entry(pm, page.x86_ia32e.pml4e_value) &&
                is_user_exec_entry(pm, page.x86_ia32e.pdpte_value) &&
                (page.size == VMI_PS_1GB || is_user_exec_entry(pm, page.x86_ia32e.pgd_value)) &&
                (page.size != VMI_PS_4KB || is_user_exec_entry(pm, page.x86_ia32e.pte_value));
        case VMI_PM_PAE:
            return is_user_exec_entry(pm, page.x86_pae.pgd_value) &&
                (page.size != VMI_PS_4KB || is_user_exec_entry(pm, page.x86_pae.pte_value));
        case VMI_PM_LEGACY:
            return is_user_exec_entry(pm, page.x86_legacy.pgd_value) &&
                (page.size != VMI_PS_4KB || is_user_exec_entry(pm, page.x86_legacy.pte_value));
        default:
            return false;
    }
}

bool is_user_code_address(drakvuf_t drakvuf, drakvuf_trap_info* info, addr_t addr)
{
    page_mode_t pm = drakvuf_get_page_mode(drakvuf);
    if (pm == VMI_PM_IA32E && addr >= USER_SPACE_END_IA32E)
        return false;

    page_info_t page = {};

    vmi_instance_t vmi = drakvuf_lock_and_get_vmi(drakvuf);
    status_t status = vmi_pagetable_lookup_extended(vmi, info->regs->cr3, addr, &page);
    drakvuf_release_vmi(drakvuf);

    return VMI_SUCCESS == status && is_user_code_page(pm, page);
}

ReturnHook::ReturnHook(drakvuf_t drakvuf, cb_wrapper_t cb, const char* display_name)
    : BaseHook(drakvuf),
      callback_(cb),
      display_name_(g_strdup(display_name))
{}

ReturnHook::~ReturnHook()
{
    if (this->drakvuf_ && this->trap_)
    {
        PRINT_DEBUG("[LIBHOOK] destroying return hook...\n");
        // read in libhook.hpp why this happens
        this->trap_->cb = [](drakvuf_t, drakvuf_trap_info_t*) -> event_response_t
        {
            PRINT_DEBUG("[LIBHOOK] drakvuf called deleted hook, replaced by nullstub\n");
            return VMI_EVENT_RESPONSE_NONE;
        };
        if (this->display_name_ != this->trap_->name)
        {
            g_free(this->display_name_);
            drakvuf_remove_trap(this->drakvuf_, this->trap_, [](drakvuf_trap_t* trap)
            {
                trap->data = nullptr;
                delete trap;
            });
        }
        else
        {
            drakvuf_remove_trap(this->drakvuf_, this->trap_, [](drakvuf_trap_t* trap)
            {
                trap->data = nullptr;
                g_free(const_cast<char*>(trap->name));
                delete trap;
            });
        }
        this->display_name_ = nullptr;
    }
    else
    {
        // otherwise this has been moved from and we don't free the trap
        // as the ownership has been passed elsewhere, so we do nothing
        PRINT_DEBUG("[LIBHOOK] destruction not needed, as return hook was moved from\n");
        g_free(this->display_name_);
    }
}

std::shared_ptr<CallResult> ReturnHook::params()
{
    return this->params_;
}

} // namespace libhook

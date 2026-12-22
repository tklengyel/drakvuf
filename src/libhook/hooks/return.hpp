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
#pragma once

#include <libhook/hooks/base.hpp>
#include <libhook/call_result.hpp>

namespace libhook
{

/**
 * @brief Is this address on an executable user page of the current process.
 *
 * The guest chooses the return address of a call made in user mode: without this check the return breakpoint could
 * land in kernel code or in a data page. An address in the middle of an instruction is not detected.
 */
bool is_user_code_address(drakvuf_t drakvuf, drakvuf_trap_info* info, addr_t addr);

class ReturnHook : public BaseHook
{
public:
    /**
     * @brief Factory function to create the trap and perform hooking at the same time.
     *
     * Params - ...
     */
    template<typename Params = CallResult>
    [[nodiscard]]
    static auto create(drakvuf_t, drakvuf_trap_info* info, cb_wrapper_t cb, const char* display_name, int ttl,
        bool syscall_user_return = false)
    -> std::unique_ptr<ReturnHook>;

    /**
     * unhook on dctor
     */
    ~ReturnHook() override;

    /**
     * delete copy and move ctors, as this class has ownership via RAII
     */
    ReturnHook(const ReturnHook&) = delete;
    ReturnHook(ReturnHook&&) = delete;

    /**
     * delete copy and move assignment operators, as this class has ownership via RAII
     */
    ReturnHook& operator=(const ReturnHook&) = delete;
    ReturnHook& operator=(ReturnHook&&) = delete;

    std::shared_ptr<CallResult> params() override;

    cb_wrapper_t callback_ = nullptr;
    drakvuf_trap_t* trap_ = nullptr;
    std::shared_ptr<CallResult> params_;
    char* display_name_;

protected:
    /**
     * Hide ctor from users, as we enforce factory function usage.
     */
    ReturnHook(drakvuf_t, cb_wrapper_t cb, const char* display_name);
};

template<typename Params>
auto ReturnHook::create(drakvuf_t drakvuf, drakvuf_trap_info* info, cb_wrapper_t cb, const char* display_name, int ttl,
    bool syscall_user_return)
-> std::unique_ptr<ReturnHook>
{
    PRINT_DEBUG("[LIBHOOK] creating return hook\n");

    auto ret_addr = drakvuf_get_function_return_address(drakvuf, info);
    if (!ret_addr)
    {
        PRINT_DEBUG("[LIBHOOK] Failed to receive return addr of function\n");
        return {};
    }

    // syscall_user_return: for a function entered from a user-mode syscall, hook the user-mode return
    // address instead (the callback then runs after the syscall returned, not in kernel context)
    addr_t user_rsp = 0;
    bool user_mode_return = syscall_user_return &&
        drakvuf_get_syscall_return_point(drakvuf, info, &ret_addr, &user_rsp);

    if ((user_mode_return || (info->regs->cs_sel & 3)) &&
        !is_user_code_address(drakvuf, info, ret_addr))
    {
        PRINT_DEBUG("[LIBHOOK] return address 0x%lx is not in user code, not hooked\n", ret_addr);
        return {};
    }

    auto trap = new drakvuf_trap_t();
    trap->breakpoint.lookup_type = LOOKUP_DTB;
    // TODO: decide whether to use CR3 or PID
    trap->breakpoint.dtb = info->regs->cr3;
    trap->breakpoint.addr_type = ADDR_VA;
    trap->breakpoint.addr = ret_addr;
    trap->breakpoint.module = info->trap->breakpoint.module;

    trap->type = BREAKPOINT;
    trap->ah_cb = nullptr;
    trap->ttl = ttl;
    trap->cb = [](drakvuf_t drakvuf, drakvuf_trap_info_t* info) -> event_response_t
    {
        // The breakpoint sits on the return address, so it can also be hit by another thread or process
        // returning to it, or by a recursive call: only call back for the call this hook was created for.
        if (!GetTrapParams(info)->verifyResultCallParams(drakvuf, info))
            return VMI_EVENT_RESPONSE_NONE;
        return GetTrapHook<ReturnHook>(info)->callback_(drakvuf, info);
    };

    // not using std::make_unique because ctor is private
    auto hook = std::unique_ptr<ReturnHook>(new ReturnHook(drakvuf, cb, display_name ?: "ReturnHook"));
    hook->trap_ = trap;
    hook->trap_->name = hook->display_name_;

    static_assert(std::is_base_of_v<CallResult, Params>, "Params must derive from CallResult");
    static_assert(std::is_default_constructible_v<Params>, "Params must be default constructible");

    // pupulate backref
    hook->params_ = std::make_shared<Params>();
    hook->params_->hook_ = hook.get();
    hook->trap_->data = static_cast<void*>(hook->params_.get());
    hook->params_->setResultCallParams(drakvuf, info);
    // The return check compares RSP: at the user-mode return it is the user RSP
    if (user_mode_return)
        hook->params_->target_rsp = user_rsp;

    if (!drakvuf_add_trap(drakvuf, hook->trap_))
    {
        PRINT_DEBUG("[LIBHOOK] failed to create trap for return hook\n");
        hook->trap_->data = nullptr;
        delete hook->trap_;
        hook->trap_ = nullptr;
        hook->params_.reset();
        return {};
    }

    PRINT_DEBUG("[LIBHOOK] return hook OK\n");
    return hook;
}

}  // namespace libhook

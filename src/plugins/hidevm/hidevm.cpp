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
#include <glib.h>
#include <inttypes.h>
#include <algorithm>
#include <string>
#include <libvmi/libvmi.h>
#include <assert.h>
#include <libdrakvuf/json-util.h>
#include <libdrakvuf/libdrakvuf.h>

#include "plugins/output_format.h"
#include "hidevm.h"
#include "private.h"

event_response_t hidevm::NtClose_cb(drakvuf_t, drakvuf_trap_info_t* info)
{
    auto vmi = vmi_lock_guard(drakvuf);
    auto params = libhook::GetTrapParams(info);

    auto hook_ID = make_hook_id(info, params->target_rsp);

    // We need to set our fake handle value with 0 to avoid invalid handle exception
    if (this->NtClose_hook.count(hook_ID))
    {
        uint64_t Handle = drakvuf_get_function_argument(drakvuf, info, 1);
        if (Handle == this->FakeWmiGuidHandle)
        {
            if (DRAKVUF_MUTATE_OK != drakvuf_set_vcpu_reg(drakvuf, info, RCX, 0))
            {
                PRINT_DEBUG("[HIDEVM] Breakpoint on NtClose: Failed to set RCX to 0\n");
            }
            this->stage = 0;
            this->query_stage = 0;
            this->NtClose_hook.erase(hook_ID);
        }
    }

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t hidevm::ReturnNtDeviceIoControlFile_cb(drakvuf_t, drakvuf_trap_info_t* info)
{
    auto vmi = vmi_lock_guard(drakvuf);
    auto params = libhook::GetTrapParams(info);

    auto hook_ID = make_hook_id(info, params->target_rsp);

    // Verify that hook for this thread was created
    if (this->ret_hooks.count(hook_ID))
    {
        if (this->stage == STAGE_WMI_OPEN_BLOCK)
        {
            if (info->regs->rax == STATUS_WMI_GUID_NOT_FOUND)
            {
                ACCESS_CONTEXT(ctx,
                    .translate_mechanism = VMI_TM_PROCESS_DTB,
                    .dtb = info->regs->cr3,
                    .addr = this->addr_WmiKmRequestOpenBlock_Handle
                );
                // Set fake handle value of WmiGuid
                if (DRAKVUF_MUTATE_OK == drakvuf_write(drakvuf, info, &ctx, sizeof(this->FakeWmiGuidHandle), &this->FakeWmiGuidHandle))
                {
                    if (DRAKVUF_MUTATE_OK == drakvuf_set_vcpu_reg(drakvuf, info, RAX, STATUS_SUCCESS))
                    {
                        this->stage = STAGE_WMI_QUERY_GUID_INFORMATION;
                    }
                    else
                    {
                        this->stage = 0;
                        PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_OPEN_GUID_BLOCK): Failed to set RAX to STATUS_SUCCESS\n");
                    }
                }
                else
                {
                    this->stage = 0;
                    PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_OPEN_GUID_BLOCK) Failed to write fake WmiGuid Handle\n");
                }
            }
            this->ret_hooks.erase(hook_ID);
        }
        else if (this->stage == STAGE_WMI_QUERY_GUID_INFORMATION)
        {
            ACCESS_CONTEXT(ctx,
                .translate_mechanism = VMI_TM_PROCESS_DTB,
                .dtb = info->regs->cr3,
                .addr = this->addr_InputBuffer_Status
            );

            uint64_t InputBuffer_Status = 0;
            if (DRAKVUF_MUTATE_OK == drakvuf_write(drakvuf, info, &ctx, sizeof(InputBuffer_Status), &InputBuffer_Status))
            {
                ctx.addr = this->addr_IoStatusBlock_Information;
                uint64_t IoStatusBlock_Information = 0x10;
                // IoStatusBlock.Information on return from NtDeviceIoControlFile with IOCTL_WMI_QUERY_GUID_INFORMATION should contain 0x10
                if (DRAKVUF_MUTATE_OK == drakvuf_write(drakvuf, info, &ctx, sizeof(IoStatusBlock_Information), &IoStatusBlock_Information))
                {
                    if (DRAKVUF_MUTATE_OK == drakvuf_set_vcpu_reg(drakvuf, info, RAX, STATUS_SUCCESS))
                    {
                        this->stage = STAGE_WMI_QUERY_ALL_DATA;
                    }
                    else
                    {
                        this->stage = 0;
                        PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_GUID_INFORMATION): Failed to set RAX to STATUS_SUCCESS\n");
                    }
                }
                else
                {
                    this->stage = 0;
                    PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_GUID_INFORMATION): Failed to write InputBuffer.Status\n");
                }
            }
            else
            {
                this->stage = 0;
                PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_GUID_INFORMATION): Failed to write InputBuffer.Status\n");
            }
            this->addr_InputBuffer_Status = 0;
            this->addr_IoStatusBlock_Information = 0;
            this->ret_hooks.erase(hook_ID);
        }
        else if (this->stage == STAGE_WMI_QUERY_ALL_DATA)
        {
            uint32_t out_WmiKmQueryData_Length = 0;
            uint32_t out_WmiKmQueryData_Flags = 0;
            uint32_t out_WmiKmQueryData_DataLen = 0;
            uint64_t out_IoStatusBlock_Information = 0;

            if (this->query_stage == 1)
            {
                ACCESS_CONTEXT(ctx,
                    .translate_mechanism = VMI_TM_PROCESS_DTB,
                    .dtb = info->regs->cr3,
                    .addr = this->addr_InputBuffer + WmiKmQueryData_Length
                );
                // Prepare data on first return from NtDeviceIoControlFile with IOCTL_WMI_QUERY_ALL_DATA
                out_WmiKmQueryData_Length = 0x38;
                if (DRAKVUF_MUTATE_OK == drakvuf_write(drakvuf, info, &ctx, sizeof(out_WmiKmQueryData_Length), &out_WmiKmQueryData_Length))
                {
                    ctx.addr = this->addr_InputBuffer + WmiKmQueryData_Guid;
                    if (DRAKVUF_MUTATE_OK == drakvuf_write(drakvuf, info, &ctx, sizeof(binThermalZoneGuid), (void*)binThermalZoneGuid))
                    {
                        ctx.addr = this->addr_InputBuffer + WmiKmQueryData_Flags;
                        out_WmiKmQueryData_Flags = 0x20;
                        if (DRAKVUF_MUTATE_OK == drakvuf_write(drakvuf, info, &ctx, sizeof(out_WmiKmQueryData_Flags), &out_WmiKmQueryData_Flags))
                        {
                            ctx.addr = this->addr_InputBuffer + WmiKmQueryData_DataLen;
                            out_WmiKmQueryData_DataLen = sizeof(WMI_data);
                            if (DRAKVUF_MUTATE_OK == drakvuf_write(drakvuf, info, &ctx, sizeof(out_WmiKmQueryData_DataLen), &out_WmiKmQueryData_DataLen))
                            {
                                ctx.addr = this->addr_IoStatusBlock_Information;
                                out_IoStatusBlock_Information = 0x38;
                                if (DRAKVUF_MUTATE_OK == drakvuf_write(drakvuf, info, &ctx, sizeof(out_IoStatusBlock_Information), &out_IoStatusBlock_Information))
                                {
                                    if (DRAKVUF_MUTATE_OK == drakvuf_set_vcpu_reg(drakvuf, info, RAX, STATUS_SUCCESS))
                                    {
                                        this->addr_InputBuffer = 0;
                                        this->addr_IoStatusBlock_Information = 0;
                                        this->query_stage = 2;
                                    }
                                    else
                                    {
                                        this->stage = 0;
                                        PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA) Step 1: Failed to set RAX to STATUS_SUCCESS\n");
                                    }
                                }
                                else
                                {
                                    this->stage = 0;
                                    PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA) Step 1: Failed to write IoStatusBlock.Information (Bytes returned)\n");
                                }
                            }
                            else
                            {
                                this->stage = 0;
                                PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA) Step 1: Failed to write InputBuffer.DataLen\n");
                            }
                        }
                        else
                        {
                            this->stage = 0;
                            PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA) Step 1: Failed to write InputBuffer.Flags\n");
                        }
                    }
                    else
                    {
                        this->stage = 0;
                        PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA) Step 1: Failed to write InputBuffer.Guid\n");
                    }
                }
                else
                {
                    this->stage = 0;
                    PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA) Step 1: Failed to write InputBuffer.Length\n");
                }
            }
            else if (this->query_stage == 2)
            {
                ACCESS_CONTEXT(ctx,
                    .translate_mechanism = VMI_TM_PROCESS_DTB,
                    .dtb = info->regs->cr3,
                    .addr = this->addr_InputBuffer
                );

                // Set fake data to OutputBuffer, that should be returned
                if (DRAKVUF_MUTATE_OK == drakvuf_write(drakvuf, info, &ctx, sizeof(WMI_data), (void*)WMI_data))
                {
                    out_IoStatusBlock_Information = sizeof(WMI_data);
                    ctx.addr = this->addr_IoStatusBlock_Information;
                    if (DRAKVUF_MUTATE_OK == drakvuf_write(drakvuf, info, &ctx, sizeof(out_IoStatusBlock_Information), &out_IoStatusBlock_Information))
                    {
                        if (DRAKVUF_MUTATE_OK == drakvuf_set_vcpu_reg(drakvuf, info, RAX, STATUS_SUCCESS))
                        {
                            this->addr_InputBuffer_Status = 0;
                            this->addr_IoStatusBlock_Information = 0;
                            // NtClose_cb looks the hook up with the NtClose syscall entry hook's
                            // ID (whose target_rsp is always 0), so key it the same way instead
                            // of with this return hook's target_rsp
                            this->NtClose_hook[make_hook_id(info, 0)] = this->createSyscallHook("NtClose", &hidevm::NtClose_cb);
                            fmt::print(this->format, "hidevm", drakvuf, info,
                                keyval("Reason", fmt::Qstr("MSAcpi_ThermalZoneTemperature query spoofed"))
                            );
                        }
                        else
                        {
                            this->stage = 0;
                            PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA) Step 2: Failed to write InputBuffer.Status\n");
                        }
                    }
                    else
                    {
                        this->stage = 0;
                        PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA) Step 2: Failed to write IoStatusBlock.Information\n");
                    }
                }
                else
                {
                    this->stage = 0;
                    PRINT_DEBUG("[HIDEVM] Breakpoint on return NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA) Step 2: Failed to write WMI data buffer\n");
                }
            }
            this->ret_hooks.erase(hook_ID);
        }
    }

    return VMI_EVENT_RESPONSE_NONE;
}

static bool check_process_is_wmiprvse(drakvuf_trap_info_t* info)
{
    const char* wmiprvse_proc = "windows\\system32\\wbem\\wmiprvse.exe";
    std::string attached_process(info->attached_proc_data.name);
    std::transform(attached_process.begin(), attached_process.end(), attached_process.begin(), [](unsigned char c)
    {
        return std::tolower(c);
    });

    return (attached_process.find(wmiprvse_proc) != std::string::npos);
}

event_response_t hidevm::NtDeviceIoControlFile_cb(drakvuf_t, drakvuf_trap_info_t* info)
{
    auto vmi = vmi_lock_guard(drakvuf);

    uint64_t IoControlCode = drakvuf_get_function_argument(drakvuf, info, 6) & 0xFFFFFFFF;
    // Hook ID is needed to validate, that syscall return hook is in the same context as our hook chain
    auto params = libhook::GetTrapParams(info);
    auto hook_ID = make_hook_id(info, params->target_rsp);

    // First NtDeviceIoControlFile call with IoControlCode IOCTL_WMI_OPEN_GUID_BLOCK should return WmiGuid handle
    if (IoControlCode == IOCTL_WMI_OPEN_GUID_BLOCK)
    {
        if (check_process_is_wmiprvse(info))
        {
            if (this->stage != 0)
                return VMI_EVENT_RESPONSE_NONE;
            addr_t InputBuffer = 0;
            InputBuffer = drakvuf_get_function_argument(drakvuf, info, 7); // InputBuffer -> *WMI_KM_REQUEST_OPEN_BLOCK
            if (!InputBuffer)
            {
                PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_OPEN_GUID_BLOCK): Failed to read InputBuffer argument\n");
                return VMI_EVENT_RESPONSE_NONE;
            }

            addr_t InputBuffer_GuidObjectAttributes = 0; // WMI_KM_REQUEST_OPEN_BLOCK.GuidObjectAttributes
            uint64_t GuidObjectAttributes_Length = 0;
            addr_t GuidObjectAttributes_ObjectName = 0;
            unicode_string_t* guid_object_name = nullptr;
            unicode_string_t guid_object_name_utf8;

            ACCESS_CONTEXT(ctx,
                .translate_mechanism = VMI_TM_PROCESS_DTB,
                .dtb = info->regs->cr3,
                .addr = InputBuffer + WmiKmRequestOpenBlock_ObjectAttributes
            );
            // We need to check that (*WMI_KM_REQUEST_OPEN_BLOCK)InputBuffer->GuidObjectAttributes->ObjectName contains thermal zone GUID
            if (VMI_FAILURE == vmi_read_64(vmi, &ctx, &InputBuffer_GuidObjectAttributes))
            {
                PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_OPEN_GUID_BLOCK): Failed to read GuidObjectAttributes address\n");
                return VMI_EVENT_RESPONSE_NONE;
            }

            ctx.addr = InputBuffer_GuidObjectAttributes + this->objattr_length;
            if (VMI_FAILURE == vmi_read_64(vmi, &ctx, &GuidObjectAttributes_Length))
            {
                PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_OPEN_GUID_BLOCK): Failed to read GuidObjectAttributes.Length\n");
                return VMI_EVENT_RESPONSE_NONE;
            }
            if (GuidObjectAttributes_Length != 0x30)
            {
                PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_OPEN_GUID_BLOCK): Invalid GuidObjectAttributes Length\n");
                return VMI_EVENT_RESPONSE_NONE;
            }

            ctx.addr = InputBuffer_GuidObjectAttributes + this->objattr_name;
            if (VMI_FAILURE == vmi_read_64(vmi, &ctx, &GuidObjectAttributes_ObjectName))
            {
                PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_OPEN_GUID_BLOCK): Failed to read GuidObjectAttributes.ObjectName\n");
                return VMI_EVENT_RESPONSE_NONE;
            }

            if (!GuidObjectAttributes_ObjectName)
            {
                PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_OPEN_GUID_BLOCK): Invalid GuidObjectAttributes.ObjectName\n");
                return VMI_EVENT_RESPONSE_NONE;
            }

            ctx.addr = GuidObjectAttributes_ObjectName;
            guid_object_name = vmi_read_unicode_str(vmi, &ctx);
            if (guid_object_name)
            {
                memset(&guid_object_name_utf8, 0, sizeof(guid_object_name_utf8));
                if (VMI_FAILURE == vmi_convert_str_encoding(guid_object_name, &guid_object_name_utf8, "UTF-8"))
                {
                    PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_OPEN_GUID_BLOCK): Failed to convert Guid ObjectName to UTF-8\n");
                    vmi_free_unicode_str(guid_object_name);
                    return VMI_EVENT_RESPONSE_NONE;
                }
                if (!strcmp((const char*)guid_object_name_utf8.contents, "\\WmiGuid\\A1BC18C0-A7C8-11D1-BF3C-00A0C9062910"))
                {
                    PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_OPEN_GUID_BLOCK): GUID ObjectName: %s\n", guid_object_name_utf8.contents);
                    // We need to save address of Handle field, to write fake handle in syscall return hook
                    this->addr_WmiKmRequestOpenBlock_Handle = InputBuffer + WmiKmRequestOpenBlock_Handle;
                    // After validating GUID value we set 1st stage hook
                    this->stage = STAGE_WMI_OPEN_BLOCK;
                    auto hook = this->createReturnHook(info, &hidevm::ReturnNtDeviceIoControlFile_cb);
                    // Save original PID and TID to validate that next steps are in the same chain
                    this->prev_hook_ID = hook_ID;
                    // ret_hooks must be keyed by the return hook's own target_rsp, since
                    // that is the value ReturnNtDeviceIoControlFile_cb derives its hook_ID from
                    auto ret_params = libhook::GetTrapParams(hook->trap_);
                    this->ret_hooks[make_hook_id(info, ret_params->target_rsp)] = std::move(hook);
                }
                vmi_free_unicode_str(guid_object_name);
                free(guid_object_name_utf8.contents);
            }
        }
    }
    // Second stage of getting data is checking the status of WmiGuid
    else if (IoControlCode == IOCTL_WMI_QUERY_GUID_INFORMATION && hook_ID == this->prev_hook_ID)
    {
        if (check_process_is_wmiprvse(info))
        {
            if (this->stage == STAGE_WMI_QUERY_GUID_INFORMATION)
            {
                addr_t InputBuffer = 0;
                addr_t IoStatusBlock = 0;
                addr_t InputBuffer_Handle = 0;

                InputBuffer = drakvuf_get_function_argument(drakvuf, info, 7); // InputBuffer -> WMI_KM_REQUEST_GUID_INFO*
                IoStatusBlock = drakvuf_get_function_argument(drakvuf, info, 5);

                if (!InputBuffer)
                {
                    PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_QUERY_GUID_INFORMATION): Failed to read InputBuffer\n");
                    this->stage = 0;
                    return VMI_EVENT_RESPONSE_NONE;
                }
                if (!IoStatusBlock)
                {
                    PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_QUERY_GUID_INFORMATION): Failed to read IoStatusBlock\n");
                    this->stage = 0;
                    return VMI_EVENT_RESPONSE_NONE;
                }

                ACCESS_CONTEXT(ctx,
                    .translate_mechanism = VMI_TM_PROCESS_DTB,
                    .dtb = info->regs->cr3,
                    .addr = InputBuffer + WmiKmRequestQueryGuidInfo_Handle
                );
                if (VMI_FAILURE == vmi_read_64(vmi, &ctx, &InputBuffer_Handle))
                {
                    PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_QUERY_GUID_INFORMATION): Failed to read InputBuffer.Handle\n");
                    this->stage = 0;
                    return VMI_EVENT_RESPONSE_NONE;
                }

                if (InputBuffer_Handle == this->FakeWmiGuidHandle)
                {
                    // Addresses of InputBuffer.Status and IoStatusBlock.Information are saved to spoof values in return hook
                    this->addr_InputBuffer_Status = InputBuffer + WmiKmRequestQueryGuidInfo_Status;
                    this->addr_IoStatusBlock_Information = IoStatusBlock + this->iostatusblock_information;

                    auto hook = this->createReturnHook(info, &hidevm::ReturnNtDeviceIoControlFile_cb);
                    auto ret_params = libhook::GetTrapParams(hook->trap_);
                    this->ret_hooks[make_hook_id(info, ret_params->target_rsp)] = std::move(hook);
                }
            }
        }
    }
    // Third stage of getting data consists of 2 steps: 1) Get data size 2) Get data
    else if (IoControlCode == IOCTL_WMI_QUERY_ALL_DATA && hook_ID == this->prev_hook_ID)
    {
        if (check_process_is_wmiprvse(info))
        {
            if (this->stage == STAGE_WMI_QUERY_ALL_DATA)
            {
                addr_t InputBuffer = 0;
                addr_t IoStatusBlock = 0;
                addr_t InputBuffer_Handle = 0;

                InputBuffer = drakvuf_get_function_argument(drakvuf, info, 7); // InputBuffer -> WMI_KM_QUERY_DATA*
                IoStatusBlock = drakvuf_get_function_argument(drakvuf, info, 5);
                if (!InputBuffer)
                {
                    PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA): Failed to read InputBuffer\n");
                    this->stage = 0;
                    return VMI_EVENT_RESPONSE_NONE;
                }
                if (!IoStatusBlock)
                {
                    PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA): Failed to read IoStatusBlock\n");
                    this->stage = 0;
                    return VMI_EVENT_RESPONSE_NONE;
                }

                ACCESS_CONTEXT(ctx,
                    .translate_mechanism = VMI_TM_PROCESS_DTB,
                    .dtb = info->regs->cr3,
                    .addr = InputBuffer + WmiKmQueryData_Handle
                );
                if (VMI_FAILURE == vmi_read_64(vmi, &ctx, &InputBuffer_Handle))
                {
                    PRINT_DEBUG("[HIDEVM] Breakpoint in WmiPrvSE.exe NtDeviceIoControlFile(IOCTL_WMI_QUERY_ALL_DATA): Failed to read InputBuffer.Handle\n");
                    this->stage = 0;
                    return VMI_EVENT_RESPONSE_NONE;
                }
                if (InputBuffer_Handle == this->FakeWmiGuidHandle)
                {
                    this->addr_IoStatusBlock_Information = IoStatusBlock + this->iostatusblock_information;
                    this->addr_InputBuffer = InputBuffer;

                    // If this is a first call with IOCTL_WMI_QUERY_ALL_DATA we set the first stage
                    if (!this->query_stage)
                        this->query_stage = 1;
                    auto hook = this->createReturnHook(info, &hidevm::ReturnNtDeviceIoControlFile_cb);
                    auto ret_params = libhook::GetTrapParams(hook->trap_);
                    this->ret_hooks[make_hook_id(info, ret_params->target_rsp)] = std::move(hook);
                }
            }
        }
    }

    return VMI_EVENT_RESPONSE_NONE;
}

static auto IWbemServices__ExecQuery_args()
{
    std::vector<std::unique_ptr<ArgumentPrinter>> args;
    args.emplace_back(std::make_unique<ArgumentPrinter>("This"));
    args.emplace_back(std::make_unique<ArgumentPrinter>("strQueryLanguage"));
    args.emplace_back(std::make_unique<ArgumentPrinter>("strQuery"));
    args.emplace_back(std::make_unique<ArgumentPrinter>("lFlags"));
    args.emplace_back(std::make_unique<ArgumentPrinter>("pCtx"));
    args.emplace_back(std::make_unique<ArgumentPrinter>("ppEnum"));

    return args;
}

static std::size_t check_object_name(std::string& query)
{
    const char* object_prefix1 = "win32_perfformatteddata";
    const char* object_prefix2 = "win32_perfrawdata";

    std::size_t sel_pos  = query.find("select");
    std::size_t from_pos = query.find("from");
    std::size_t obj_pos1 = query.find(object_prefix1);
    std::size_t obj_pos2 = query.find(object_prefix2);

    if (sel_pos != std::string::npos && from_pos != std::string::npos)
    {
        if (obj_pos1 != std::string::npos)
            return obj_pos1;
        if (obj_pos2 != std::string::npos)
            return obj_pos2;
    }

    return std::string::npos;
}

static bool replace_object_name(drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t cr3, addr_t addr_strQuery, std::size_t object_name_pos)
{
    unicode_string_t replacement_utf8;
    unicode_string_t replacement_utf16;
    bool result = false;

    replacement_utf8.contents = reinterpret_cast<uint8_t*>(strdup("Win32_BIOS"));

    if (replacement_utf8.contents)
    {
        replacement_utf8.encoding = "UTF-8";
        replacement_utf8.length = strlen(reinterpret_cast<char*>(replacement_utf8.contents)) + 1;

        if (VMI_SUCCESS == vmi_convert_str_encoding(&replacement_utf8, &replacement_utf16, "UTF-16LE"))
        {
            ACCESS_CONTEXT(ctx,
                .translate_mechanism = VMI_TM_PROCESS_DTB,
                .dtb = cr3,
                .addr = addr_strQuery + object_name_pos * 2
            );
            if (DRAKVUF_MUTATE_OK == drakvuf_write(drakvuf, info, &ctx, replacement_utf16.length, replacement_utf16.contents))
            {
                result = true;
            }
            else
            {
                PRINT_DEBUG("[HIDEVM] IWbemServices::ExecQuery: failed to replace strQuery\n");
            }
            free(replacement_utf16.contents);
        }
        else
        {
            PRINT_DEBUG("[HIDEVM] IWbemServices::ExecQuery: failed to replace strQuery\n");
        }
        free(replacement_utf8.contents);
    }
    else
    {
        PRINT_DEBUG("[HIDEVM] IWbemServices::ExecQuery: failed to allocate memory for strQuery\n");
    }

    return result;
}

static void check_and_replace_query_string(drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t addr_strQuery)
{
    hook_target_entry_t* target = (hook_target_entry_t*)info->trap->data;
    auto plugin = (hidevm*)target->plugin;
    auto vmi = vmi_lock_guard(drakvuf);

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = addr_strQuery
    );
    unicode_string_t* strQuery = drakvuf_read_wchar_string(drakvuf, &ctx);

    if (strQuery)
    {
        std::string query(reinterpret_cast<char*>(strQuery->contents), strQuery->length);
        std::transform(query.begin(), query.end(), query.begin(), [](unsigned char c)
        {
            return std::tolower(c);
        });

        std::size_t object_name_pos = check_object_name(query);

        if (object_name_pos != std::string::npos)
        {
            PRINT_DEBUG("[HIDEVM] IWbemServices::ExecQuery: WQL Query string: %s\n", strQuery->contents);
            if (replace_object_name(drakvuf, info, info->regs->cr3, addr_strQuery, object_name_pos))
            {
                fmt::print(plugin->format, "hidevm", drakvuf, info,
                    keyval("Reason", fmt::Qstr("WMI query spoofed")),
                    keyval("strQuery", fmt::Qstr(query.c_str()))
                );
            }
        }
        vmi_free_unicode_str(strQuery);
    }
    else
        PRINT_DEBUG("[HIDEVM] IWbemServices::ExecQuery: Failed to read strQuery parameter\n");
}

static event_response_t ExecQuery_handler(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    hook_target_entry_t* target = (hook_target_entry_t*)info->trap->data;
    if (target->pid != info->attached_proc_data.pid)
        return VMI_EVENT_RESPONSE_NONE;

    addr_t addr_strQuery = drakvuf_get_function_argument(drakvuf, info, 3);
    if (addr_strQuery)
        check_and_replace_query_string(drakvuf, info, addr_strQuery);
    else
        PRINT_DEBUG("[HIDEVM] IWbemServices::ExecQuery: strQuery is NULL\n");

    return VMI_EVENT_RESPONSE_NONE;
}

static void on_dll_discovered(drakvuf_t drakvuf, std::string const& dll_name, const dll_view_t* dll, void* extra)
{
    hidevm* plugin = (hidevm*)extra;

    plugin->wanted_hooks.visit_hooks_for(dll_name, [&](const auto& e)
    {
        drakvuf_request_usermode_hook(drakvuf, dll, &e, ExecQuery_handler, plugin);
    });
}

static void on_dll_hooked(drakvuf_t drakvuf, const dll_view_t* dll, const std::vector<hook_target_view_t>& targets, void* extra)
{
    PRINT_DEBUG("[HIDEVM] DLL hooked - done\n");
}

namespace
{
struct fastprox_offset_t
{
    uint32_t build;
    addr_t offset_x64;
    addr_t offset_async_x64;
    addr_t offset_x32;
    addr_t offset_async_x32;
};

// fastprox.dll is a different binary in almost every Windows 10 and
// Windows 11 build, so IWbemServices::ExecQuery needs its own offset per
// build (the single offset used for all of Windows 10 before was only
// right for 1803).
// ExecQueryAsync is hooked too: PowerShell's Get-WmiObject/Get-CimInstance
// calls it instead of the synchronous ExecQuery, so without it the spoofing
// never triggers for that (very common) client. Both take strQuery as their
// 3rd argument in this ABI, so they share the same handler. Extracted from
// Microsoft's public symbol server (fastprox.pdb) for the binaries shipped
// on each release's installation media (System32 and SysWOW64).
const fastprox_offset_t fastprox_offsets[] =
{
    { 10240, 0x2f640, 0x2f500, 0x0a4b0, 0x0a3c0 }, // Windows 10 1507
    { 10586, 0x305b0, 0x30470, 0x0a3c0, 0x0a2d0 }, // 1511
    { 14393, 0x2d0f0, 0x2cfb0, 0x2dba0, 0x2dab0 }, // 1607
    { 15063, 0x04040, 0x03f00, 0x30570, 0x30490 }, // 1703
    { 16299, 0x2b140, 0x2b000, 0x2ff30, 0x2fe50 }, // 1709
    { 17134, 0x2b280, 0x2b140, 0x30690, 0x305b0 }, // 1803
    { 17763, 0x2aae0, 0x05fa0, 0x2c8d0, 0x2c7f0 }, // 1809
    { 18362, 0x0c8f0, 0x07210, 0x2d3e0, 0x2d2a0 }, // 1903
    { 18363, 0x0c8f0, 0x07210, 0x2d3e0, 0x2d2a0 }, // 1909
    { 19041, 0x0d740, 0x0d8c0, 0x0c7e0, 0x09fb0 }, // 2004
    { 19042, 0x0d740, 0x0d8c0, 0x0c7e0, 0x09fb0 }, // 20H2
    { 19043, 0x0d740, 0x0d8c0, 0x0c7e0, 0x09fb0 }, // 21H1
    { 19044, 0x0d740, 0x0d8c0, 0x0c7e0, 0x09fb0 }, // 21H2
    { 19045, 0x0d740, 0x0d8c0, 0x0c7e0, 0x09fb0 }, // 22H2
    { 22000, 0x26fb0, 0x26e20, 0x28ef0, 0x2bb90 }, // Windows 11 21H2
    { 22621, 0x1a6a0, 0x1a290, 0x0d490, 0x0ab80 }, // 22H2
    { 22631, 0x1a6a0, 0x1a290, 0x0d490, 0x0ab80 }, // 23H2
    { 26100, 0x363c0, 0x37000, 0x0d570, 0x0ae10 }, // 24H2
    { 26200, 0x36560, 0x371a0, 0x0d580, 0x0ae10 }, // 25H2
    { 28000, 0x3c020, 0x3b550, 0x0d840, 0x0ab80 }, // 26H1 (Insider)
};
} // namespace

static const fastprox_offset_t* find_fastprox_offsets(uint32_t nt_build_number)
{
    for (const auto& e : fastprox_offsets)
        if (e.build == nt_build_number)
            return &e;

    return nullptr;
}

// Windows 11 is reported as VMI_OS_WINDOWS_10 by LibVMI (same NT major/minor
// version), and the fastprox.dll offsets differ per build on both, so the
// exact build number is needed. NtBuildNumber sits at a fixed offset in
// KUSER_SHARED_DATA since Windows Vista.
static uint32_t read_nt_build_number(drakvuf_t drakvuf)
{
    auto vmi = vmi_lock_guard(drakvuf);

    // KUSER_SHARED_DATA's well-known VA on x64 is 0xFFFFF78000000000 (was
    // missing a trailing zero here, off by a factor of 16, which made
    // vmi_translate_kv2p fail/return the wrong physical address).
    addr_t kuser = vmi_get_address_width(vmi) == 8 ? 0xFFFFF78000000000 : 0xFFDF0000;
    addr_t pkuser;
    uint32_t nt_build_number = 0;
    if (VMI_SUCCESS == vmi_translate_kv2p(vmi, kuser, &pkuser))
        vmi_read_32_pa(vmi, pkuser + 0x260, &nt_build_number);

    return nt_build_number;
}

// Windows 7 hooks IWbemServices::ExecQuery at a single fixed offset.
// Windows 10 and Windows 11 (reported as VMI_OS_WINDOWS_10 by LibVMI too)
// need a per-build offset (see find_fastprox_offsets()) and also hook
// ExecQueryAsync. Early-return style to keep this decision out of the
// caller's nesting.
static void install_win10_or_win11_execquery_hooks(drakvuf_t drakvuf, wanted_hooks_t& wanted_hooks, const HookActions& log)
{
    uint32_t nt_build_number = read_nt_build_number(drakvuf);
    const auto* e = find_fastprox_offsets(nt_build_number);
    if (!e)
    {
        PRINT_DEBUG("[HIDEVM] Unrecognized Windows build %u, ExecQuery offset unknown, WQL spoofing disabled\n", nt_build_number);
        return;
    }

    wanted_hooks.add_hook("System32\\wbem\\fastprox.dll", "IWbemServices::ExecQuery", e->offset_x64, log, IWbemServices__ExecQuery_args());
    wanted_hooks.add_hook("System32\\wbem\\fastprox.dll", "IWbemServices::ExecQueryAsync", e->offset_async_x64, log, IWbemServices__ExecQuery_args());
    if (!e->offset_x32)
        return;

    wanted_hooks.add_hook("SysWOW64\\wbem\\fastprox.dll", "IWbemServices::ExecQuery", e->offset_x32, log, IWbemServices__ExecQuery_args());
    wanted_hooks.add_hook("SysWOW64\\wbem\\fastprox.dll", "IWbemServices::ExecQueryAsync", e->offset_async_x32, log, IWbemServices__ExecQuery_args());
}

static void advance_guest_boot_time(drakvuf_t drakvuf, uint64_t delay)
{
    vmi_lock_guard vmi(drakvuf);
    // KUSER_SHARED_DATA's well-known VA on x64 is 0xFFFFF78000000000
    // (was missing a trailing zero here, off by a factor of 16, which
    // made vmi_translate_kv2p fail/return the wrong physical address).
    addr_t kuser = vmi_get_address_width(vmi) == 8 ? 0xFFFFF78000000000 : 0xFFDF0000;
    addr_t pkuser;
    if (VMI_SUCCESS != vmi_translate_kv2p(vmi, kuser, &pkuser))
    {
        PRINT_DEBUG("[HIDEVM] Failed to translate KUSER_SHARED_DATA to physical\n");
        return;
    }

    // Get TickCountMultiplier
    uint32_t multiplier = 0, ticks = 0;
    if (VMI_SUCCESS != vmi_read_32_pa(vmi, pkuser + 0x04,  &multiplier) ||
        VMI_SUCCESS != vmi_read_32_pa(vmi, pkuser + 0x320, &ticks))
    {
        PRINT_DEBUG("[HIDEVM] Failed to read KUSER_SHARED_DATA\n");
        return;
    }

    if (!multiplier)
    {
        // TickCountMultiplier of 0 would divide by zero below.
        PRINT_DEBUG("[HIDEVM] KUSER_SHARED_DATA.TickCountMultiplier is 0, boot time not advanced\n");
        return;
    }

    // Convert delay from seconds to ms and to cycles; 128-bit
    // arithmetic keeps large --hidevm-delay values from overflowing.
    const __uint128_t delay_cycles = (static_cast<__uint128_t>(delay) * 1000) << 32;
    ticks += static_cast<uint32_t>(static_cast<uint64_t>((delay_cycles / multiplier) >> 8));
    ACCESS_CONTEXT(ticks_ctx, .translate_mechanism = VMI_TM_NONE, .addr = pkuser + 0x320);
    // Not in a trap callback (startup): no callback info
    if (DRAKVUF_MUTATE_OK != drakvuf_write(drakvuf, nullptr, &ticks_ctx, sizeof(ticks), &ticks))
    {
        PRINT_DEBUG("[HIDEVM] Failed to write KUSER_SHARED_DATA\n");
    }
}

hidevm::hidevm(drakvuf_t drakvuf, const hidevm_config* config, output_format_t output): pluginex(drakvuf, output), drakvuf(drakvuf), format(output)
{
    // Advance boot time
    if (config->delay)
    {
        advance_guest_boot_time(drakvuf, config->delay);
    }
    if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "_OBJECT_ATTRIBUTES", "Length", &this->objattr_length))
    {
        PRINT_DEBUG("[HIDEVM] Failed to get nt!_OBJECT_ATTRIBUTES.Length offest\n");
        throw -1;
    }
    if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "_OBJECT_ATTRIBUTES", "ObjectName", &this->objattr_name))
    {
        PRINT_DEBUG("[HIDEVM] Failed to get nt!_OBJECT_ATTRIBUTES.ObjectName offest\n");
        throw -1;
    }
    if (!drakvuf_get_kernel_struct_member_rva(drakvuf, "_IO_STATUS_BLOCK", "Information", &this->iostatusblock_information))
    {
        PRINT_DEBUG("[HIDEVM] Failed to get nt!_IO_STATUS_BLOCK.Information offest\n");
        throw -1;
    }

    this->NtDeviceIoControlFile_hook = createSyscallHook("NtDeviceIoControlFile", &hidevm::NtDeviceIoControlFile_cb);

    // Usermode hooking for WQL spoofing
    if (!drakvuf_are_userhooks_supported(drakvuf))
    {
        PRINT_DEBUG("[HIDEVM] Usermode hooking not supported, SELECT * Win32_* requests cannot be spoofed\n");
    }
    else
    {
        win_ver_t win_ver;
        {
            auto vmi = vmi_lock_guard(drakvuf);
            win_ver = vmi_get_winver(vmi);
        }
        const auto log = HookActions::empty();

        addr_t offset_IWbemServices__ExecQuery_win7_x64 = 0x7100;
        addr_t offset_IWbemServices__ExecQuery_win7_x32 = 0x1ebe0;

        switch (win_ver)
        {
            case VMI_OS_WINDOWS_7:
                wanted_hooks.add_hook("System32\\wbem\\fastprox.dll", "IWbemServices::ExecQuery", offset_IWbemServices__ExecQuery_win7_x64, log, IWbemServices__ExecQuery_args());
                wanted_hooks.add_hook("SysWOW64\\wbem\\fastprox.dll", "IWbemServices::ExecQuery", offset_IWbemServices__ExecQuery_win7_x32, log, IWbemServices__ExecQuery_args());
                break;
            case VMI_OS_WINDOWS_10:
                install_win10_or_win11_execquery_hooks(drakvuf, wanted_hooks, log);
                break;
            default:
                break;
        }

        if (win_ver == VMI_OS_WINDOWS_7 || win_ver == VMI_OS_WINDOWS_10)
        {
            usermode_cb_registration reg =
            {
                .pre_cb = on_dll_discovered,
                .post_cb = on_dll_hooked,
                .extra = (void*)this
            };
            drakvuf_register_usermode_callback(drakvuf, &reg);
        }
        else
        {
            PRINT_DEBUG("[HIDEVM] WMI queries (Win32_PerfFormattedData, Win32_PerfRawData) spoofing not supported for this OS\n");
        }
    }
}

bool hidevm::stop_impl()
{
    return drakvuf_stop_userhooks(drakvuf) && pluginex::stop_impl();
}

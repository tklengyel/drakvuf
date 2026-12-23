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

#include <glib.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <cassert>
#include <sstream>
#include <string>
#include <algorithm>
#include <new>
#include <vector>
#include <iterator>

#include <libinjector/libinjector.h>

#include "plugins/plugins.h"
#include "plugins/output_format.h"

#include "win.h"

using std::ostringstream;
using std::string;
using namespace fileextractor_ns;

/*****************************************************************************
 *                               Hook handlers                               *
 *****************************************************************************/

//
// The group of hooks that detects new tasks - files to dump.
//
event_response_t win_fileextractor::openfile_cb(drakvuf_t drakvuf,
    drakvuf_trap_info_t* info)
{
    if (this->is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    addr_t handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t desired_access = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t create_options = drakvuf_get_function_argument(drakvuf, info, 6);

    bool append = (desired_access & FILE_APPEND_DATA ) && !(desired_access & WRITE_ACCESS );
    bool del = create_options & FILE_DELETE_ON_CLOSE;

    if (del || append)
        createfile_cb_impl(drakvuf, info, handle, del, append);

    return VMI_EVENT_RESPONSE_NONE;
}

event_response_t win_fileextractor::createfile_cb(drakvuf_t drakvuf,
    drakvuf_trap_info_t* info)
{
    if (this->is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    addr_t handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t desired_access = drakvuf_get_function_argument(drakvuf, info, 2);
    addr_t create_options = drakvuf_get_function_argument(drakvuf, info, 9);
    bool append = (desired_access & FILE_APPEND_DATA ) && !(desired_access & WRITE_ACCESS );
    bool del = create_options & FILE_DELETE_ON_CLOSE;

    if (del || append)
        createfile_cb_impl(drakvuf, info, handle, del, append);

    return VMI_EVENT_RESPONSE_NONE;
}

void win_fileextractor::createfile_cb_impl(drakvuf_t,
    drakvuf_trap_info_t* info,
    addr_t handle, bool del, bool append)
{
    auto hook = createReturnHook<createfile_result_t>(info,
            &win_fileextractor::createfile_ret_cb);
    if (!hook)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] Failed to hook the return of the call\n");
        return;
    }

    auto params = libhook::GetTrapParams<createfile_result_t>(hook->trap_);
    params->handle = handle;
    params->append = append;
    params->del = del;

    auto hook_id = make_hook_id(info, params->target_rsp);
    createfile_ret_hooks[hook_id] = std::move(hook);
}

event_response_t win_fileextractor::createfile_ret_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    auto params_copy = *libhook::GetTrapParams<createfile_result_t>(info);

    auto hook_id = make_hook_id(info, params_copy.target_rsp);
    createfile_ret_hooks.erase(hook_id);

    // Return if NtCreateFile/NtOpenFile failed
    if (info->regs->rax)
        return VMI_EVENT_RESPONSE_NONE;

    uint32_t handle = 0;
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = params_copy.handle
    );

    vmi_lock_guard vmi(drakvuf);
    if (VMI_SUCCESS != vmi_read_32(vmi, &ctx, &handle))
        PRINT_DEBUG("[FILEEXTRACTOR] "
            "Failed to read pHandle at 0x%lx (PID %d, TID %d)\n",
            params_copy.handle,
            params_copy.target_pid,
            params_copy.target_tid);

    if (handle && is_handle_valid(handle))
    {
        auto id = make_task_id(info->attached_proc_data.pid, handle);
        if (tasks.find(id) == tasks.end())
        {
            auto reason = params_copy.del ?
                task_t::task_reason::del : task_t::task_reason::write;
            addr_t file = 0;
            auto filename = get_file_name(vmi, info, handle, &file, nullptr);

            if (exclude.match(filename))
            {
                print_extraction_exclusion(info, filename);
                return VMI_EVENT_RESPONSE_NONE;
            }

            tasks[id] = std::make_unique<task_t>(handle,
                    filename,
                    reason,
                    file);
            // save some process info
            tasks[id]->pid = info->attached_proc_data.pid;
            tasks[id]->ppid = info->attached_proc_data.ppid;
            tasks[id]->process_name = info->proc_data.name;
            tasks[id]->append = params_copy.append;
        }
    }

    return VMI_EVENT_RESPONSE_NONE;
}

static std::string get_filename(std::string dump_folder, int task_idx, std::string ext)
{
    std::stringstream file;
    file << dump_folder << "/file." << std::setw(6) << std::setfill('0') << task_idx << "." << ext;
    return file.str();
}

static std::string get_data_filename(std::string dump_folder, int task_idx)
{
    return get_filename(dump_folder, task_idx, "mm");
}

static std::string get_metadata_filename(std::string dump_folder, int task_idx)
{
    return get_filename(dump_folder, task_idx, "metadata");
}

/*
 * NTSTATUS ZwSetInformationFile(
 *  HANDLE                 FileHandle,
 *  PIO_STATUS_BLOCK       IoStatusBlock,
 *  PVOID                  FileInformation,
 *  ULONG                  Length,
 *  FILE_INFORMATION_CLASS FileInformationClass
 * );
 *
 * When FileInformationClass is FileDispositionInformation then
 * FileInformation points to:
 * struct _FILE_DISPOSITION_INFORMATION {
 *  BOOLEAN DeleteFile;
 * }
 * in case with FileDispositionInformationEx:
 * typedef struct _FILE_DISPOSITION_INFORMATION_EX {
 * ULONG Flags;
 * }
 *
 */
event_response_t win_fileextractor::setinformation_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    if (drakvuf_lookup_injection(drakvuf, info))
        drakvuf_remove_injection(drakvuf, info);

    auto task = setinformation_cb_get_task(info);
    if (!task)
        return VMI_EVENT_RESPONSE_NONE;

    vmi_lock_guard vmi(drakvuf);

    check_stack_marker(info, vmi, task);

    auto status = dispatch_task(vmi, info, *task);

    if (error::none == status || error::error == status)
    {
        remove_task(info, *task);
        return VMI_EVENT_RESPONSE_NONE;
    }

    if (error::zero_size == status)
    {
        if (this->extract_size && ( task->new_eof > this->extract_size ))
        {
            remove_task(info, *task, "Too big file");
            return VMI_EVENT_RESPONSE_NONE;
        }

        // create new file for later updates
        // save metadata
        if (!task->idx)
            task->idx = ++this->sequence_number;

        auto file = get_data_filename(this->dump_folder, task->idx);
        if (file.empty())
        {
            remove_task(info, *task, "Failed to get file name");
            return VMI_EVENT_RESPONSE_NONE;
        }

        umask(S_IWGRP|S_IWOTH);
        FILE* fp = fopen(file.data(), "a+");
        if (!fp)
        {
            remove_task(info, *task, "Failed to open backing file");
            return VMI_EVENT_RESPONSE_NONE;
        }

        fseek(fp, 0, SEEK_END);
        //make bigger file size
        if ((uint64_t)ftell(fp) < task->new_eof)
        {
            fclose(fp);
            fp = fopen(file.data(), "r+");
            if (!fp)
            {
                remove_task(info, *task, "Failed to open backing file");
                return VMI_EVENT_RESPONSE_NONE;
            }
            if (fseek(fp, task->new_eof - 1, SEEK_SET) != 0 || fputc('\0', fp) == EOF)
            {
                fclose(fp);
                remove_task(info, *task, "Failed to extend backing file");
                return VMI_EVENT_RESPONSE_NONE;
            }
        }
        fclose(fp);
        save_file_metadata(info, 0, *task);

        task->stage(task_t::stage_t::finished);
        status = error::success;
    }

    if (task_t::stage_t::finished == task->stage())
    {
        // free resourses after extraction and first NtWriteFile result from saved data
        free_resources(info, *task);
        task->extracted = true;
    }

    PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] On NtSetInformationFile handled\n"
        , info->event_uid
        , info->attached_proc_data.pid, info->attached_proc_data.tid
    );

    return VMI_EVENT_RESPONSE_NONE;
}

/*
 * NTSTATUS NtWriteFile(
 *  HANDLE           FileHandle,
 *  HANDLE           Event,
 *  PIO_APC_ROUTINE  ApcRoutine,
 *  PVOID            ApcContext,
 *  PIO_STATUS_BLOCK IoStatusBlock,
 *  VOID             Buffer,
 *  ULONG            Length,
 *  PLARGE_INTEGER   ByteOffset,
 *  PULONG           Key
 * );
 */

event_response_t win_fileextractor::writefile_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    if (drakvuf_lookup_injection(drakvuf, info))
        drakvuf_remove_injection(drakvuf, info);

    // checking the call context
    // if returned from the injected call, then we continue extracting file
    // else we make a new task, or update extracted file
    task_t* task = writefile_cb_get_task(info);
    if (!task)
        return VMI_EVENT_RESPONSE_NONE;

    addr_t handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t str = drakvuf_get_function_argument(drakvuf, info, 6);
    uint32_t len = drakvuf_get_function_argument(drakvuf, info, 7);
    addr_t offset = drakvuf_get_function_argument(drakvuf, info, 8);

    vmi_lock_guard vmi(drakvuf);

    // file extraction
    if (!task->extracted)
    {
        check_stack_marker(info, vmi, task);

        if (task->stage() == task_t::stage_t::pending && is_handle_valid(handle))
        {
            // save data needed to complete the first NtWriteFile
            task->first_len = len;
            task->first_str = str;
            task->write_offset_addr = offset;
            get_file_object_currentbyteoffset(vmi, info, handle, &task->currentbyteoffset);
            if (task->write_offset_addr)
                get_write_offset(vmi, info, task->write_offset_addr, &task->write_offset);
        }

        auto status = dispatch_task(vmi, info, *task);

        if (error::none == status || error::error == status)
        {
            remove_task(info, *task);
            return VMI_EVENT_RESPONSE_NONE;
        }

        if (error::zero_size == status)
        {
            // create new file for later updates
            // save metadata
            if (!task->idx)
                task->idx = ++this->sequence_number;

            auto file = get_data_filename(this->dump_folder, task->idx);
            if (file.empty())
            {
                remove_task(info, *task, "Failed to get file name");
                return VMI_EVENT_RESPONSE_NONE;
            }

            umask(S_IWGRP|S_IWOTH);
            FILE* fp = fopen(file.data(), "w");
            if (!fp)
            {
                remove_task(info, *task, "Failed to open backing file");
                return VMI_EVENT_RESPONSE_NONE;
            }

            fclose(fp);
            save_file_metadata(info, 0, *task);

            task->stage(task_t::stage_t::finished);
            status = error::success;
        }

        if (task_t::stage_t::finished == task->stage())
        {
            // free resourses after extraction and first NtWriteFile result from saved data
            free_resources(info, *task);
            task->extracted = true;
            writefile_cb_impl(drakvuf, info, *task, task->first_str, task->first_len);
        }
    }
    // file update
    else
    {
        task->write_offset_addr = offset;
        if (task->write_offset_addr)
            get_write_offset(vmi, info, task->write_offset_addr, &task->write_offset);
        get_file_object_currentbyteoffset(vmi, info, handle, &task->currentbyteoffset);
        writefile_cb_impl(drakvuf, info, *task, str, len);
    }

    PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] On NtWriteFile handled\n"
        , info->event_uid
        , info->attached_proc_data.pid, info->attached_proc_data.tid
    );

    return VMI_EVENT_RESPONSE_NONE;
}

void win_fileextractor::writefile_cb_impl(drakvuf_t,
    drakvuf_trap_info_t* info,
    task_t& task, uint64_t str, uint64_t len)
{
    // return hook setup
    auto hook = createReturnHook<writefile_result_t>(info,
            &win_fileextractor::writefile_ret_cb);
    if (!hook)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] Failed to hook the return of the call\n");
        return;
    }

    auto params = libhook::GetTrapParams<writefile_result_t>(hook->trap_);

    params->len = len;
    params->str = str;
    params->idx = task.idx;

    if (!task.append)
    {
        // check for special offset
        if (!task.write_offset_addr || !((task.write_offset & 0xffffffff) ^ FILE_USE_FILE_POINTER_POSITION))
            params->byteoffset = task.currentbyteoffset;
        else
            params->byteoffset = task.write_offset;
    }
    else
        params->byteoffset = FILE_WRITE_TO_END_OF_FILE;

    auto hook_id = make_hook_id(info, params->target_rsp);
    writefile_ret_hooks[hook_id] = std::move(hook);
}

bool FAILED(unsigned long rax)
{
    return (rax & 0x80000000) != 0;
}

event_response_t win_fileextractor::writefile_ret_cb(drakvuf_t drakvuf,
    drakvuf_trap_info_t* info)
{
    // get data from NtWriteFile Buffer and write it to a file with given offset
    auto params_copy = *libhook::GetTrapParams<writefile_result_t>(info);

    auto hook_id = make_hook_id(info, params_copy.target_rsp);
    writefile_ret_hooks.erase(hook_id);

    // Return if NtWriteFile failed
    // False if NT_SUCCESS or NT_INFORMATION returned
    // https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/using-ntstatus-values

    if (FAILED(info->regs->rax))
        return VMI_EVENT_RESPONSE_NONE;

    uint64_t str = params_copy.str;
    uint64_t len = params_copy.len;
    uint64_t byteoffset = params_copy.byteoffset;
    int idx = params_copy.idx;

    dump_mem_to_file(info->regs->cr3, str, idx, byteoffset, len);

    PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] On NtWriteFile return handled\n"
        , info->event_uid
        , info->attached_proc_data.pid, info->attached_proc_data.tid
    );

    return VMI_EVENT_RESPONSE_NONE;
}


event_response_t win_fileextractor::createsection_cb(drakvuf_t,
    drakvuf_trap_info_t* info)
{
    if (this->is_stopping())
        return VMI_EVENT_RESPONSE_NONE;

    vmi_lock_guard vmi(drakvuf);

    handle_t handle = drakvuf_get_function_argument(drakvuf, info, 7);
    uint32_t access_mask = drakvuf_get_function_argument(drakvuf, info, 2);

    if ( is_handle_valid(handle) &&
        (0x2 & access_mask) ) // SECTION_MAP_WRITE
    {
        auto id = make_task_id(info->attached_proc_data.pid, handle);
        if (tasks.find(id) == tasks.end())
        {
            addr_t file = 0;
            auto filename = get_file_name(vmi, info, handle, &file, nullptr);

            if (exclude.match(filename))
            {
                print_extraction_exclusion(info, filename);
                return VMI_EVENT_RESPONSE_NONE;
            }

            tasks[id] = std::make_unique<task_t>(handle,
                    filename,
                    task_t::task_reason::write,
                    file);
            // save some process info
            tasks[id]->pid = info->attached_proc_data.pid;
            tasks[id]->ppid = info->attached_proc_data.ppid;
            tasks[id]->process_name = info->proc_data.name;
        }
    }

    return VMI_EVENT_RESPONSE_NONE;
}

//
// Dumps file on last handle close.
//
event_response_t win_fileextractor::close_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info)
{
    void* injection = drakvuf_lookup_injection(drakvuf, info);
    if (injection && injection != info->trap)
    {
        // We are inside an injection started by another trap (e.g. the
        // ZwClose(section_handle) injected by setinformation_cb / writefile_cb
        // at the end of the extraction pipeline reaches NtClose via
        // KiSystemCall64). That trap owns the task and will finalize it on
        // the injection return, so we must not touch the task here.
        return VMI_EVENT_RESPONSE_NONE;
    }
    if (injection)
        drakvuf_remove_injection(drakvuf, info);

    auto task = close_cb_get_task(info);
    if (!task)
        return VMI_EVENT_RESPONSE_NONE;

    if (task && timeout && is_stopping() &&
        g_get_real_time() / G_USEC_PER_SEC - begin_stop_at > timeout)
    {
        task->stage(task_t::stage_t::finished);
        print_extraction_failure(info, task->filename, "Timeout");
    }

    // check that the file has not been extracted
    if (!task->extracted)
        close_cb_handle_unextracted(info, task);
    else
        close_cb_handle_extracted(info, task);

    PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] On NtClose handled\n"
        , info->event_uid
        , info->attached_proc_data.pid, info->attached_proc_data.tid
    );

    return VMI_EVENT_RESPONSE_NONE;
}

/*****************************************************************************
 *                                Dispatchers                                *
 *****************************************************************************/

win_fileextractor::error win_fileextractor::dispatch_task(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    error status = error::error;
    switch (task.stage())
    {
        case task_t::stage_t::pending:
            status = dispatch_pending(vmi, info, task);
            break;
        case task_t::stage_t::queryvolumeinfo:
            status = dispatch_queryvolumeinfo(vmi, info, task);
            break;
        case task_t::stage_t::queryinfo:
            status = dispatch_queryinfo(vmi, info, task);
            break;
        case task_t::stage_t::createsection:
            status = dispatch_createsection(vmi, info, task);
            break;
        case task_t::stage_t::mapview:
            status = dispatch_mapview(vmi, info, task);
            break;
        case task_t::stage_t::allocate_pool:
            status = dispatch_allocate_pool(vmi, info, task);
            break;
        case task_t::stage_t::memcpy:
            status = dispatch_memcpy(vmi, info, task);
            break;
        case task_t::stage_t::unmapview:
            status = dispatch_unmapview(vmi, info, task);
            break;
        case task_t::stage_t::close_handle:
            status = dispatch_close_handle(vmi, info, task);
            break;
        case task_t::stage_t::finished:
            break;
    }
    return status;
}

win_fileextractor::error win_fileextractor::dispatch_pending(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    // do not start dumping new file
    if (this->is_stopping())
        return error::none;

    memcpy(&task.target.regs, info->regs, sizeof(x86_registers_t));

    if (!get_file_object_flags(info, vmi, task.handle, &task.fo_flags))
        return error::error;

    task.target_process_base = info->attached_proc_data.base_addr;
    task.target.ret_pid = info->attached_proc_data.pid;
    task.target.ret_tid = info->attached_proc_data.tid;

    if (!inject_queryvolumeinfo(info, vmi, task))
        return error::error;

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_queryvolumeinfo(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (info->regs->rax)
    {
        ostringstream msg;
        msg << "ZwQueryVolumeInformationFile failed with status 0x"
            << std::hex << info->regs->rax;

        print_extraction_failure(info, task.filename, msg.str());
        return error::error;
    }
    else
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = task.queryvolumeinfo.out
        );

        struct FILE_FS_DEVICE_INFORMATION dev_info = {};
        if ((VMI_FAILURE == vmi_read(vmi,
                    &ctx,
                    sizeof(struct FILE_FS_DEVICE_INFORMATION),
                    &dev_info,
                    NULL)))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [ZwQueryVolumeInformationFile] "
                "Failed to read FsDeviceInformation\n");
            return error::error;
        }

        if (7 != dev_info.device_type) // FILE_DEVICE_DISK
        {
            ostringstream msg;
            msg << "ZwQueryVolumeInformationFile stop processing device type "
                << dev_info.device_type;

            print_extraction_failure(info, task.filename, msg.str());
            task.stage(task_t::stage_t::finished);
            return error::none;
        }

        if (!inject_queryinfo(info, vmi, task))
            return error::error;
    }

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_queryinfo(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (info->regs->rax)
    {
        ostringstream msg;
        msg << "ZwQueryInformationFile failed with status 0x"
            << std::hex << info->regs->rax;

        print_extraction_failure(info, task.filename, msg.str());
        return error::error;
    }
    else
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = task.queryvolumeinfo.out
        );

        struct FILE_STANDARD_INFORMATION dev_info = {};
        if ((VMI_FAILURE == vmi_read(vmi,
                    &ctx,
                    sizeof(dev_info),
                    &dev_info,
                    NULL)))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [ZwQueryInformationFile] "
                "Failed to read FsDeviceInformation\n");
            return error::error;
        }

        if (0 == dev_info.end_of_file)
            return error::zero_size;

        task.file_size = dev_info.end_of_file;

        if (this->extract_size && ( task.file_size > this->extract_size ))
        {
            print_extraction_failure(info, task.filename, "Too big file");
            return error::error;
        }

        if (!inject_createsection(info, vmi, task))
            return error::error;
    }

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_createsection(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (info->regs->rax)
    {
        ostringstream msg;
        msg << "ZwCreateSection failed with status 0x"
            << std::hex << info->regs->rax;
        print_extraction_failure(info, task.filename, msg.str());
        return error::error;
    }
    else
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = task.createsection.handle
        );

        if ((VMI_FAILURE == vmi_read(vmi,
                    &ctx,
                    sizeof(task.section_handle),
                    &task.section_handle,
                    NULL)))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [ZwCreateSection] "
                "Failed to read section handle\n");
            return error::error;
        }

        if (!inject_mapview(info, vmi, task))
            return error::error;
    }

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_mapview(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (info->regs->rax)
    {
        ostringstream msg;
        msg << "ZwMapViewOfSection failed with status 0x"
            << std::hex << info->regs->rax;
        print_extraction_failure(info, task.filename, msg.str());
        return error::error;
    }
    else
    {
        ACCESS_CONTEXT(ctx,
            .translate_mechanism = VMI_TM_PROCESS_DTB,
            .dtb = info->regs->cr3,
            .addr = task.mapview.base
        );

        if ((VMI_FAILURE == vmi_read(vmi,
                    &ctx,
                    sizeof(task.view_base),
                    &task.view_base,
                    NULL)))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [ZwMapViewOfSection] "
                "Failed to read view base\n");
            return error::error;
        }

        // TODO Why to read this field? Add check for size?
        ctx.addr = task.mapview.size;
        uint64_t view_size = 0;
        if ((VMI_FAILURE == vmi_read(vmi,
                    &ctx,
                    sizeof(view_size),
                    &view_size,
                    NULL)))
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [ZwMapViewOfSection] "
                "Failed to read view size\n");
            return error::error;
        }

        // TODO Why to allocate pool at this stage? May be earlier?
        addr_t pool = find_pool();
        if (!pool)
        {
            if (!inject_allocate_pool(info, vmi, task))
                return error::error;
        }
        else
        {
            task.pool = pool;
            if (!inject_memcpy(info, vmi, task))
                return error::error;
        }
    }

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_allocate_pool(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (info->regs->rax)
    {
        this->pools[info->regs->rax] = false;

        task.pool = info->regs->rax;
        // TODO Check why I have done in old version?
        // if (!inject_unmapview(info, vmi, task))
        //     return error::error;
        if (!inject_memcpy(info, vmi, task))
            return error::error;
    }
    else
    {
        print_extraction_failure(info,
            task.filename,
            "ExAllocatePoolWithTag failed to allocate pool");
        return error::error;
    }

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_memcpy(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (!task.idx)
        task.idx = ++this->sequence_number;
    read_vm(vmi, info, task);
    task.file_offset += task.bytes_to_read;
    if (task.file_offset >= task.file_size)
        save_file_metadata(info, 0, task);

    if (!inject_unmapview(info, vmi, task))
        return error::error;

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_unmapview(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    if (task.file_offset < task.file_size)
    {
        if (!inject_mapview(info, vmi, task))
            return error::error;
    }
    else if (!inject_close_handle(info, vmi, task))
        return error::error;

    return error::success;
}

win_fileextractor::error win_fileextractor::dispatch_close_handle(
    vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    task.stage(task_t::stage_t::finished);

    return error::success;
}

/*****************************************************************************
 *                             Injection helpers                             *
 *****************************************************************************/

bool win_fileextractor::inject_queryvolumeinfo(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));
    regs.rsp = task.target.regs.rsp;

    std::array<argument, 5> args{};
    struct IO_STATUS_BLOCK_32 io_status_block_32 = {};
    struct IO_STATUS_BLOCK_64 io_status_block_64 = {};
    struct FILE_FS_DEVICE_INFORMATION dev_info = {};

    init_int_argument(&args[0], task.handle);
    if (is32bit)
        init_struct_argument(&args[1], io_status_block_32);
    else
        init_struct_argument(&args[1], io_status_block_64);
    init_struct_argument(&args[2], dev_info);
    init_int_argument(&args[3], sizeof(dev_info));
    init_int_argument(&args[4], FileFsDeviceInformation);

    if (DRAKVUF_MUTATE_OK != try_inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->queryvolumeinfo_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;
    task.queryvolumeinfo.out = args[2].data_on_stack;

    task.stage(task_t::stage_t::queryvolumeinfo);
    return true;
}

bool win_fileextractor::inject_queryinfo(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));
    regs.rsp = task.target.regs.rsp;

    std::array<argument, 5> args{};
    struct IO_STATUS_BLOCK_32 io_status_block_32 = {};
    struct IO_STATUS_BLOCK_64 io_status_block_64 = {};
    struct FILE_STANDARD_INFORMATION dev_info = {};

    init_int_argument(&args[0], task.handle);
    if (is32bit)
        init_struct_argument(&args[1], io_status_block_32);
    else
        init_struct_argument(&args[1], io_status_block_64);
    init_struct_argument(&args[2], dev_info);
    init_int_argument(&args[3], sizeof(dev_info));
    init_int_argument(&args[4], FileStandardInformation);

    if (DRAKVUF_MUTATE_OK != try_inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->queryinfo_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;
    task.queryinfo.out = args[2].data_on_stack;

    task.stage(task_t::stage_t::queryinfo);
    return true;
}

bool win_fileextractor::inject_createsection(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));
    regs.rsp = task.target.regs.rsp;

    std::array<argument, 7> args{};
    handle_t section_handle = 0;
    struct _LARGE_INTEGER max_size = { 0 };
    max_size.QuadPart = task.file_size;

    init_struct_argument(&args[0], section_handle); // SectionHandle
    init_int_argument(&args[1], 0xf0005); // DesiredAccess = SECTION_MAP_READ | SECTION_QUERY
    init_int_argument(&args[2], 0); // ObjectAttributes = 0
    init_struct_argument(&args[3], max_size); // MaximumSize = 0
    init_int_argument(&args[4], 2); // SectionPageProtection = PAGE_READONLY
    init_int_argument(&args[5], 0x8000000); // AllocationAttributes = SEC_COMMIT
    init_int_argument(&args[6], task.handle); // FileHandle

    if (DRAKVUF_MUTATE_OK != try_inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->createsection_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;
    task.createsection.handle = args[0].data_on_stack;

    task.stage(task_t::stage_t::createsection);
    return true;
}

bool win_fileextractor::inject_mapview(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));
    regs.rsp = task.target.regs.rsp;

    std::array<argument, 10> args{};
    uint64_t base = 0;
    struct _LARGE_INTEGER offset = { 0 };
    offset.QuadPart = task.file_offset;
    uint64_t view_size = std::min(task.file_size - task.file_offset, BYTES_TO_READ);

    init_int_argument   (&args[0], task.section_handle); // SectionHandle
    init_int_argument   (&args[1], 0xffffffffffffffff); // ProcessHandle = current process pseudo handle
    init_struct_argument(&args[2], base); // BaseAddress
    init_int_argument   (&args[3], 0); // ZeroBits
    init_int_argument   (&args[4], 0); // CommitSize
    init_struct_argument(&args[5], offset); // SectionOffset
    init_struct_argument(&args[6], view_size); // ViewSize
    init_int_argument   (&args[7], 1); // InheritDisposition
    init_int_argument   (&args[8], 0); // AllocationType
    init_int_argument   (&args[9], 2); // Win32Protect

    if (DRAKVUF_MUTATE_OK != try_inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->mapview_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;
    task.mapview.base = args[2].data_on_stack;
    task.mapview.size = args[6].data_on_stack;

    task.stage(task_t::stage_t::mapview);
    return true;
}

bool win_fileextractor::inject_allocate_pool(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));
    regs.rsp = task.target.regs.rsp;

    std::array<argument, 3> args{};
    init_int_argument(&args[0], 0); // NonPagedPool
    init_int_argument(&args[1], BYTES_TO_READ);
    init_int_argument(&args[2], 0);

    if (DRAKVUF_MUTATE_OK != try_inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->exallocatepool_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;

    task.stage(task_t::stage_t::allocate_pool);
    return true;
}

bool win_fileextractor::inject_memcpy(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    task.bytes_to_read = std::min(task.file_size - task.file_offset, BYTES_TO_READ);

    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));
    // Remove stack arguments and home space from previous injection
    regs.rsp = task.target.regs.rsp;

    std::array<argument, 3> args{};
    init_int_argument(&args[0], task.pool);
    init_int_argument(&args[1], task.view_base);
    init_int_argument(&args[2], task.bytes_to_read);

    if (DRAKVUF_MUTATE_OK != try_inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->memcpy_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;

    task.stage(task_t::stage_t::memcpy);
    return true;
}

bool win_fileextractor::inject_unmapview(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));
    regs.rsp = task.target.regs.rsp;

    std::array<argument, 2> args{};

    init_int_argument(&args[0], 0xffffffffffffffff); // current process pseudo handle
    init_int_argument(&args[1], task.view_base);

    if (DRAKVUF_MUTATE_OK != try_inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->unmapview_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;

    task.stage(task_t::stage_t::unmapview);
    return true;
}

bool win_fileextractor::inject_close_handle(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    task_t& task)
{
    // Remove stack arguments and home space from previous injection
    x86_registers_t regs;
    memcpy(&regs, info->regs, sizeof(x86_registers_t));
    regs.rsp = task.target.regs.rsp;

    std::array<argument, 1> args{};

    init_int_argument(&args[0], task.section_handle);

    if (DRAKVUF_MUTATE_OK != try_inject_function_call(drakvuf, info, &regs, args.data(), args.size(), this->close_handle_va, task.set_stack_marker()))
        return false;

    task.target.ret_rsp = regs.rsp;

    task.stage(task_t::stage_t::close_handle);
    return true;
}

/*****************************************************************************
 *                                 Routines                                  *
 *****************************************************************************/

void win_fileextractor::check_stack_marker(
    drakvuf_trap_info_t* info,
    vmi_lock_guard& vmi,
    task_t* task)
{
    if (task->stage() != task_t::stage_t::pending &&
        task->stage() != task_t::stage_t::finished)
    {
        ACCESS_CONTEXT(ctx);
        ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
        ctx.dtb = info->regs->cr3;
        ctx.addr = task->stack_marker_va();
        uint64_t stack_marker;

        if ( VMI_SUCCESS == vmi_read_64(vmi, &ctx, &stack_marker) &&
            stack_marker != task->stack_marker())
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] [%d:%d] "
                "Stack marker check failed at %#lx: "
                "expected %#lx, result %#lx\n"
                , info->event_uid
                , info->attached_proc_data.pid, info->attached_proc_data.tid
                , task->target.ret_pid, (int)task->stage()
                , task->stack_marker_va(), task->stack_marker(), stack_marker
            );
        }
    }
}

bool win_fileextractor::get_file_object_handle_count(drakvuf_trap_info_t* info,
    handle_t handle,
    uint64_t* handle_count)
{
    if (!handle_count)
        return false;

    addr_t obj = drakvuf_get_obj_by_handle(drakvuf,
            info->attached_proc_data.base_addr,
            handle);
    if (!obj)
        return false; // Break operatioin to not crash VM

    addr_t handles = obj + this->offsets[OBJECT_HEADER_HANDLE_COUNT];

    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.addr = handles;
    ctx.dtb = info->regs->cr3;

    uint64_t handles_value = 0;
    bool success = (VMI_SUCCESS == drakvuf_read_addr(drakvuf,
                info,
                &ctx,
                &handles_value));
    if (success)
        *handle_count = handles_value;

    return success;
}

bool win_fileextractor::get_file_object_flags(drakvuf_trap_info_t* info,
    vmi_instance_t vmi,
    handle_t handle,
    uint64_t* flags)
{
    addr_t obj = drakvuf_get_obj_by_handle(drakvuf,
            info->attached_proc_data.base_addr,
            handle);
    if (!obj)
        return false; // Break operatioin to not crash VM

    addr_t file = obj + this->offsets[OBJECT_HEADER_BODY];
    addr_t fileflags = file + this->offsets[FILE_OBJECT_FLAGS];

    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.addr = fileflags;
    ctx.dtb = info->regs->cr3;

    uint32_t flags_value;
    bool success = (VMI_SUCCESS == vmi_read_32(vmi, &ctx, &flags_value));
    if (success && flags) *flags = flags_value;
    return success;
}

std::string win_fileextractor::get_file_name(vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    addr_t handle,
    addr_t* out_file,
    addr_t* out_filetype)
{
    std::string unknown{"<UNKNOWN>"};
    addr_t obj = drakvuf_get_obj_by_handle(drakvuf,
            info->attached_proc_data.base_addr,
            handle);

    if (!obj)
        return unknown;

    addr_t file = obj + this->offsets[OBJECT_HEADER_BODY];
    addr_t filename = file + this->offsets[FILE_OBJECT_FILENAME];
    addr_t filetype = file + this->offsets[FILE_OBJECT_TYPE];

    if (out_file)
        *out_file = file;

    if (out_filetype)
        *out_filetype = filetype;

    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.addr = filetype;
    ctx.dtb = info->regs->cr3;

    uint8_t type = 0;
    if (VMI_FAILURE == vmi_read_8(vmi, &ctx, &type))
        return unknown;

    if (type != 5)
        return unknown;

    unicode_string_t* filename_us = drakvuf_read_unicode(drakvuf,
            info,
            filename);
    if (!filename_us) return unknown;
    std::string ret = {(const char*)filename_us->contents};
    vmi_free_unicode_str(filename_us);
    return ret;
}

bool win_fileextractor::get_file_object_currentbyteoffset(vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    handle_t handle,
    uint64_t* currentbyteoffset)
{
    addr_t obj = drakvuf_get_obj_by_handle(drakvuf,
            info->attached_proc_data.base_addr,
            handle);
    if (!obj)
        return false; // Break operatioin to not crash VM
    addr_t file = obj + this->offsets[OBJECT_HEADER_BODY];
    addr_t fileflags = file + this->offsets[FILE_OBJECT_CURRENTBYTEOFFSET];

    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.addr = fileflags;
    ctx.dtb = info->regs->cr3;

    uint64_t offset_value;
    bool success = (VMI_SUCCESS == vmi_read_64(vmi, &ctx, &offset_value));
    if (success && currentbyteoffset) *currentbyteoffset = offset_value;
    return success;
}

bool win_fileextractor::get_write_offset(vmi_instance_t vmi, drakvuf_trap_info_t* info, addr_t offset_addr, uint64_t* write_offset)
{
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = offset_addr
    );
    bool success = (VMI_SUCCESS == vmi_read_64(vmi, &ctx, write_offset));
    return success;
}

void win_fileextractor::print_file_information(drakvuf_trap_info_t* info,
    task_t& task)
{
    std::string flags = parse_flags(task.fo_flags, fo_flags_map, this->format);
    std::string r;
    switch (task.reason)
    {
        case task_t::task_reason::write:
            r = "WriteFile";
            break;
        case task_t::task_reason::createsection:
            r = "CreateSection";
            break;
        case task_t::task_reason::del:
            r = "DeleteFile";
            break;
        default:
            r = "Unknown";
            break;
    }

    std::optional<fmt::Qstr<std::string>> file_sha256;
    if (!task.file_sha256.empty())
        file_sha256 = task.file_sha256;

    fmt::print(this->format, "fileextractor", drakvuf, info,
        keyval("FileName", fmt::Estr(task.filename)),
        keyval("Size", fmt::Nval(task.file_size)),
        keyval("FileHash", file_sha256),
        keyval("Flags", fmt::Xval(task.fo_flags)),
        flagsval("FlagsExpanded", flags),
        keyval("SeqNum", fmt::Nval(task.idx)),
        keyval("Reason", fmt::Qstr(r)),
        keyval("isClosed", fmt::Nval(task.closed))
    );
}

void win_fileextractor::print_plugin_close_information(drakvuf_trap_info_t* info,
    task_t& task)
{
    std::string flags = parse_flags(task.fo_flags, fo_flags_map, this->format);
    std::string r;
    switch (task.reason)
    {
        case task_t::task_reason::write:
            r = "WriteFile";
            break;
        case task_t::task_reason::createsection:
            r = "CreateSection";
            break;
        case task_t::task_reason::del:
            r = "DeleteFile";
            break;
        default:
            r = "Unknown";
            break;
    }

    std::optional<fmt::Qstr<std::string>> file_sha256;
    if (!task.file_sha256.empty())
        file_sha256 = task.file_sha256;

    fmt::print(this->format, "fileextractor_close", drakvuf, info,
        keyval("Time", TimeVal{UNPACK_TIMEVAL(g_get_real_time())}),
        keyval("ProcessName", fmt::Qstr(task.process_name)),
        keyval("PID", fmt::Nval(task.pid)),
        keyval("PPID", fmt::Nval(task.ppid)),
        keyval("FileName", fmt::Estr(task.filename)),
        keyval("Size", fmt::Nval(task.file_size)),
        keyval("FileHash", file_sha256),
        keyval("Flags", fmt::Xval(task.fo_flags)),
        flagsval("FlagsExpanded", flags),
        keyval("SeqNum", fmt::Nval(task.idx)),
        keyval("Reason", fmt::Qstr(r)),
        keyval("isClosed", fmt::Nval(task.closed))
    );
}

void win_fileextractor::calc_checksum(task_t& task)
{
    auto file = get_data_filename(this->dump_folder, task.idx);
    if (file.empty())
        return;

    umask(S_IWGRP|S_IWOTH);
    FILE* fp = fopen(file.data(), "r");
    if (!fp)
        return;

    long end_pos = (fseek(fp, 0, SEEK_END) == 0) ? ftell(fp) : -1;
    if (end_pos < 0)
    {
        fclose(fp);
        return;
    }
    uint64_t size = end_pos;

    task.file_size = size;
    if (this->hash_size && ( task.file_size > this->hash_size ))
    {
        fclose(fp);
        PRINT_DEBUG("[FILEEXTRACTOR] Too big file to calculate hash\n");
        return;
    }

    if (fseek(fp, 0, SEEK_SET) != 0)
    {
        fclose(fp);
        return;
    }

    unsigned char list[4096];
    GChecksum* checksum = g_checksum_new(G_CHECKSUM_SHA256);
    if (!checksum)
    {
        fclose(fp);
        return;
    }

    // Hash exactly the `size` bytes measured above, so that the reported size and the hash cover the same bytes
    uint64_t remaining = size;
    while (remaining > 0)
    {
        size_t numread = fread(list, sizeof(list[0]), std::min<uint64_t>(sizeof(list), remaining), fp);
        if (numread == 0)
            break;
        g_checksum_update(checksum, list, numread);
        remaining -= numread;
    }

    // Read error, or the file is shorter than it was a moment ago: no hash rather than a wrong one
    if (remaining != 0 || ferror(fp))
    {
        g_checksum_free(checksum);
        fclose(fp);
        return;
    }

    task.file_size = size;
    task.file_sha256 = g_checksum_get_string(checksum);
    g_checksum_free(checksum);
    fclose(fp);
    return;
}

void win_fileextractor::print_extraction_failure(drakvuf_trap_info_t* info,
    const string& filename,
    const string& message)
{
    fmt::print(this->format, "fileextractor_fail", drakvuf, info,
        keyval("FileName", fmt::Estr(filename)),
        keyval("Message", fmt::Qstr(message))
    );
}

void win_fileextractor::print_extraction_exclusion(drakvuf_trap_info_t* info,
    const std::string& filename)
{
    fmt::print(this->format, "fileextractor_skip", drakvuf, info,
        keyval("FileName", fmt::Estr(filename)),
        keyval("Message", fmt::Qstr("Excluded by filter"))
    );
}

void win_fileextractor::save_file_metadata(drakvuf_trap_info_t* info,
    addr_t control_area,
    task_t& task)
{
    auto file = get_metadata_filename(this->dump_folder, task.idx);
    if (file.empty())
        return;

    umask(S_IWGRP|S_IWOTH);
    FILE* fp = fopen(file.data(), "w");
    if (!fp)
        return;

    json_object* jobj = json_object_new_object();
    if (!jobj)
    {
        fclose(fp);
        return;
    }

    json_object_object_add(jobj,
        "FileName",
        json_object_new_string(task.filename.data()));

    json_object_object_add(jobj,
        "FileSize",
        json_object_new_int64(task.file_size));

    json_object_object_add(jobj,
        "FileFlags",
        json_object_new_string_fmt("0x%lx (%s)",
            task.fo_flags,
            parse_flags(task.fo_flags, fo_flags_map, OUTPUT_DEFAULT, "0").c_str()));

    json_object_object_add(jobj,
        "SequenceNumber",
        json_object_new_int(task.idx));

    json_object_object_add(jobj,
        "ControlArea",
        json_object_new_string_fmt("0x%lx", control_area));

    json_object_object_add(jobj,
        "PID",
        json_object_new_int64(static_cast<uint64_t>(info->attached_proc_data.pid)));

    json_object_object_add(jobj,
        "PPID",
        json_object_new_int64(static_cast<uint64_t>(info->attached_proc_data.ppid)));

    json_object_object_add(jobj,
        "ProcessName",
        json_object_new_string(info->attached_proc_data.name));

    fprintf(fp, "%s\n", json_object_get_string(jobj));
    fclose(fp);

    json_object_put(jobj);
}

void win_fileextractor::update_file_metadata(drakvuf_trap_info_t* info,
    task_t& task)
{
    //update metadata: change size, add sha256
    auto file = get_metadata_filename(this->dump_folder, task.idx);
    if (file.empty())
        return;

    umask(S_IWGRP|S_IWOTH);
    FILE* fp = fopen(file.data(), "r+");
    if (!fp)
        return;
    long end_pos = (fseek(fp, 0, SEEK_END) == 0) ? ftell(fp) : -1;
    if (end_pos < 0 || fseek(fp, 0, SEEK_SET) != 0)
    {
        fclose(fp);
        return;
    }
    uint64_t size = end_pos;

    // NULL-terminate buffer to avoid "heap-buffer-overflow"
    std::unique_ptr<char[]> buf(new (std::nothrow) char[size+1]());
    if (!buf)
    {
        fclose(fp);
        return;
    }
    if (size != fread(buf.get(), sizeof(char), size, fp))
    {
        fclose(fp);
        return;
    }

    json_object* jobj = json_tokener_parse(buf.get());
    if (!jobj)
    {
        fclose(fp);
        return;
    }

    json_object_object_add(jobj,
        "FileSize",
        json_object_new_int64(task.file_size));

    json_object_object_add(jobj,
        "FileHash",
        json_object_new_string(task.file_sha256.data()));


    // Rewrite from the start; if the seek fails, leave the file as it is rather than appending a second object
    if (fseek(fp, 0, SEEK_SET) == 0)
        fprintf(fp, "%s\n", json_object_get_string(jobj));
    fclose(fp);

    json_object_put(jobj);
}

bool win_fileextractor::save_file_chunk(int file_sequence_number,
    void* buffer,
    size_t size)
{
    auto file = get_data_filename(this->dump_folder, file_sequence_number);
    if (file.empty())
        return false;

    umask(S_IWGRP|S_IWOTH);
    FILE* fp = fopen(file.data(), "a");
    if (!fp) return false;

    bool success = (fwrite(buffer, size, 1, fp) == 1);
    fclose(fp);

    return success;
}

bool win_fileextractor::save_file_chunk_rb(int file_sequence_number, uint64_t currentoffset,
    void* buffer,
    size_t size)
{
    auto file = get_data_filename(this->dump_folder, file_sequence_number);
    if (file.empty())
        return false;

    umask(S_IWGRP|S_IWOTH);
    FILE* fp = fopen(file.data(), "rb+");
    if (!fp) return false;

    // check for special offset
    int seek_ret;
    if (!((currentoffset & 0xffffffff) ^ FILE_WRITE_TO_END_OF_FILE))
        seek_ret = fseek(fp, 0, SEEK_END);
    else
        seek_ret = fseek(fp, currentoffset, SEEK_SET);

    if (seek_ret != 0)
    {
        fclose(fp);
        return false;
    }

    bool success = (fwrite(buffer, size, 1, fp) == 1);
    fclose(fp);

    return (bool)success;
}

void win_fileextractor::dump_mem_to_file(uint64_t cr3, addr_t str, int idx, uint64_t offset, size_t size)
{
    vmi_lock_guard vmi(drakvuf);
    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = cr3,
        .addr = str
    );
    addr_t currentbyteoffset = offset;
    addr_t aligned_size = size & ~(VMI_PS_4KB - 1);

    auto intra_page_offset = ctx.addr & (VMI_PS_4KB - 1);
    if (size & (VMI_PS_4KB - 1))
        aligned_size += VMI_PS_4KB;

    if (size + intra_page_offset > aligned_size)
        aligned_size += VMI_PS_4KB;


    auto num_pages = aligned_size / VMI_PS_4KB ;

    try
    {
        std::vector<void*> access_ptrs(num_pages, nullptr);

        if (VMI_SUCCESS != drakvuf_mmap_guest_ro(drakvuf, &ctx, num_pages, access_ptrs.data()))
            return;

        for (size_t i = 0; i < num_pages; i++)
        {
            size_t write_size = size;

            if (write_size > VMI_PS_4KB - intra_page_offset)
                write_size = VMI_PS_4KB - intra_page_offset;

            if (access_ptrs[i])
            {
                save_file_chunk_rb(idx, currentbyteoffset, static_cast<uint8_t*>(access_ptrs[i]) + intra_page_offset, write_size);
                // check for special offset
                if (((currentbyteoffset & 0xffffffff) ^ FILE_WRITE_TO_END_OF_FILE))
                    currentbyteoffset += write_size;
                munmap(access_ptrs[i], VMI_PS_4KB);
            }

            intra_page_offset = 0;
            size -= write_size;
        }
    }
    catch (const std::exception& ex)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] failed to read memory buffer: %s\n", ex.what());
        return;
    }

    return;
}

uint64_t win_fileextractor::make_task_id(vmi_pid_t pid, handle_t handle)
{
    uint64_t u64_pid = pid;
    uint64_t u64_handle = handle;
    return (u64_pid << 32) | u64_handle;
}

uint64_t win_fileextractor::make_task_id(task_t& task)
{
    return make_task_id(task.target.ret_pid, task.handle);
}

void win_fileextractor::free_pool(addr_t va)
{
    for (auto& pool: pools)
        if (va == pool.first)
        {
            pool.second = true;
            return;
        }
}

addr_t win_fileextractor::find_pool()
{
    for (auto& pool: pools)
        if (pool.second)
        {
            pool.second = false;
            return pool.first;
        }

    return 0;
}

void win_fileextractor::free_resources(drakvuf_trap_info_t* info, task_t& task)
{
    PRINT_DEBUG(
        "[FILEEXTRACTOR] Free task: "
        "pid %d, name '''%s''', stage %d\n"
        , task.target.ret_pid, task.filename.data()
        , (int)task.stage());
    drakvuf_set_registers(drakvuf, info, &task.target.regs);
    free_pool(task.pool);
}

void win_fileextractor::remove_task(drakvuf_trap_info_t* info, task_t& task,
    const char* fail_msg, bool restore_registers)
{
    if (fail_msg)
        print_extraction_failure(info, task.filename, fail_msg);

    PRINT_DEBUG(
        "[FILEEXTRACTOR] Remove task: "
        "pid %lu, handle %#lx, name '''%s''', stage %d\n"
        , task.pid, task.handle, task.filename.data()
        , (int)task.stage());

    if (restore_registers)
        free_resources(info, task);

    tasks.erase(make_task_id(task));
}

void win_fileextractor::read_vm(vmi_instance_t vmi,
    drakvuf_trap_info_t* info,
    task_t& task)
{
    auto size = task.bytes_to_read;
    if (!size)
        return;

    ACCESS_CONTEXT(ctx,
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3,
        .addr = task.pool
    );

    auto num_pages = size / VMI_PS_4KB;
    if (num_pages * VMI_PS_4KB < size)
        ++num_pages;
    auto access_ptrs = new void* [num_pages] { 0 };

    uint64_t bytes_read = 0;
    if (VMI_SUCCESS == drakvuf_mmap_guest_ro(drakvuf, &ctx, num_pages, access_ptrs))
        for (size_t i = 0; i < num_pages; ++i)
            if (access_ptrs[i])
            {
                uint64_t bytes_to_read = std::min((uint64_t)VMI_PS_4KB, size - bytes_read);
                bytes_read += bytes_to_read;
                save_file_chunk(task.idx, static_cast<uint8_t*>(access_ptrs[i]), bytes_to_read);
                munmap(access_ptrs[i], VMI_PS_4KB);
            }

    delete[] access_ptrs;
}

bool win_fileextractor::is_handle_valid(handle_t handle)
{
    return handle && !VMI_GET_BIT(handle, 31);
}

task_t* win_fileextractor::close_cb_get_task(drakvuf_trap_info_t* info)
{
    task_t* task = nullptr;
    for (auto& i: tasks)
        if (drakvuf_check_return_context(drakvuf,
                info,
                i.second->target.ret_pid,
                i.second->target.ret_tid,
                i.second->target.ret_rsp))
        {
            task = i.second.get();
            break;
        }

    if (!task && !is_stopping())
    {
        auto handle = drakvuf_get_function_argument(drakvuf, info, 1);
        /* If there are more then one open handle to the file. So do nothing. */
        uint64_t handle_count = 1;
        if (get_file_object_handle_count(info, handle, &handle_count) &&
            handle_count > 1)
            return VMI_EVENT_RESPONSE_NONE;
        auto id = make_task_id(info->attached_proc_data.pid, handle);
        auto task_it = tasks.find(id);

        /* The system closes handle to untracked resource. So do nothing. */
        if ( tasks.end() == task_it)
        {
            return nullptr;
        }

        task = task_it->second.get();
    }

    return task;
}

void win_fileextractor::close_cb_handle_unextracted(drakvuf_trap_info_t* info,
    task_t* task)
{
    vmi_lock_guard vmi(drakvuf);

    // extract file and close task
    if ( task->reason == task_t::task_reason::write)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] [%d:%d]"
            "Skip 'write' task on close handle\n"
            , info->event_uid
            , info->attached_proc_data.pid, info->attached_proc_data.tid
            , task->target.ret_pid, (int)task->stage()
        );
        return;
    }

    check_stack_marker(info, vmi, task);

    auto status = dispatch_task(vmi, info, *task);

    if (error::error == status || error::none == status)
    {
        task->stage(task_t::stage_t::finished);
        task->error = true;
        status = error::success;
    }

    if (error::zero_size == status)
    {
        // create new file for later updates
        // save metadata
        if (!task->idx)
            task->idx = ++this->sequence_number;

        auto file = get_data_filename(this->dump_folder, task->idx);
        if (file.empty())
        {
            remove_task(info, *task, "Failed to get file name");
            return;
        }

        umask(S_IWGRP|S_IWOTH);
        FILE* fp = fopen(file.data(), "w");
        if (!fp)
        {
            remove_task(info, *task, "Failed to open backing file");
            return;
        }

        fclose(fp);
        save_file_metadata(info, 0, *task);

        task->stage(task_t::stage_t::finished);
        status = error::success;
    }

    if (task_t::stage_t::finished == task->stage())
    {
        calc_checksum(*task);
        update_file_metadata(info, *task);
        print_file_information(info, *task);
        remove_task(info, *task);
    }
}

void win_fileextractor::close_cb_handle_extracted(drakvuf_trap_info_t* info,
    task_t* task)
{
    // close task
    auto handle = drakvuf_get_function_argument(drakvuf, info, 1);
    if (handle != task->handle)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] "
            "Skip on input handle %#lx not equal task handle %#lx\n"
            , info->event_uid
            , info->attached_proc_data.pid, info->attached_proc_data.tid
            , handle, task->handle
        );
        return;
    }

    /* If there are more then one open handle to the file. So do nothing. */
    uint64_t handle_count = 1;
    if (get_file_object_handle_count(info, task->handle, &handle_count) &&
        handle_count > 1)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] "
            "Skip on handle count %lu\n"
            , info->event_uid
            , info->attached_proc_data.pid, info->attached_proc_data.tid
            , handle_count
        );
        return;
    }

    if (task->error)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] [%d:%d]"
            "Skip on task error state\n"
            , info->event_uid
            , info->attached_proc_data.pid, info->attached_proc_data.tid
            , task->target.ret_pid, (int)task->stage()
        );
        // No need to restore registsers because not in return from injection
        remove_task(info, *task, nullptr, false);
        return;
    }

    task->closed = true;
    calc_checksum(*task);
    update_file_metadata(nullptr, *task);
    print_file_information(info, *task);
    // No need to restore registsers because not in return from injection
    remove_task(info, *task, nullptr, false);
}

task_t* win_fileextractor::get_task_for_delete(vmi_instance_t vmi,
    drakvuf_trap_info_t* info, handle_t handle, addr_t fileinfo,
    uint32_t fileinfoclass)
{
    if (!is_handle_valid(handle))
        return nullptr;

    bool delete_requested = false;
    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.dtb = info->regs->cr3;
    ctx.addr = fileinfo;

    switch (fileinfoclass)
    {
        case FILE_DISPOSITION_INFORMATION:
        {
            uint8_t delete_file = 0;
            delete_requested = VMI_SUCCESS == vmi_read_8(vmi, &ctx, &delete_file) &&
                delete_file;
            break;
        }
        case FILE_DISPOSITION_INFORMATION_EX:
        {
            uint32_t flags = 0;
            delete_requested = VMI_SUCCESS == vmi_read_32(vmi, &ctx, &flags) &&
                (flags & FILE_DISPOSITION_DELETE);
            break;
        }
        default:
            return nullptr;
    }

    if (!delete_requested)
        return nullptr;

    auto id = make_task_id(info->attached_proc_data.pid, handle);
    if (tasks.find(id) == tasks.end())
    {
        addr_t file = 0;
        auto filename = get_file_name(vmi, info, handle, &file, nullptr);

        if (exclude.match(filename))
        {
            print_extraction_exclusion(info, filename);
            return nullptr;
        }

        tasks[id] = std::make_unique<task_t>(handle,
                filename,
                task_t::task_reason::del,
                file);
        // save some process info
        tasks[id]->pid = info->attached_proc_data.pid;
        tasks[id]->ppid = info->attached_proc_data.ppid;
        tasks[id]->process_name = info->proc_data.name;
    }

    return tasks.find(id)->second.get();
}

task_t* win_fileextractor::get_task_for_eof(vmi_instance_t vmi,
    drakvuf_trap_info_t* info, handle_t handle, addr_t fileinfo)
{
    if (!is_handle_valid(handle))
        return nullptr;

    uint64_t eof = 0;
    ACCESS_CONTEXT(ctx);
    ctx.translate_mechanism = VMI_TM_PROCESS_DTB;
    ctx.dtb = info->regs->cr3;
    ctx.addr = fileinfo;

    if ( VMI_SUCCESS != vmi_read_64(vmi, &ctx, &eof) )
        return nullptr;

    auto id = make_task_id(info->attached_proc_data.pid, handle);
    if (tasks.find(id) == tasks.end())
    {
        addr_t file = 0;
        auto filename = get_file_name(vmi, info, handle, &file, nullptr);

        if (exclude.match(filename))
        {
            print_extraction_exclusion(info, filename);
            return nullptr;
        }

        tasks[id] = std::make_unique<task_t>(handle,
                filename,
                task_t::task_reason::write,
                file);
        // save some process info
        tasks[id]->pid = info->attached_proc_data.pid;
        tasks[id]->ppid = info->attached_proc_data.ppid;
        tasks[id]->process_name = info->proc_data.name;
    }

    task_t* task = tasks.find(id)->second.get();
    task->new_eof = eof;
    return task;
}

task_t* win_fileextractor::setinformation_cb_get_task(drakvuf_trap_info_t* info)
{
    vmi_lock_guard vmi(drakvuf);

    // checking the call context
    // if returned from the injected call, then we continue extracting file
    // else we make a new task, or update extracted file
    task_t* task = nullptr;
    for (auto& i: tasks)
        if (drakvuf_check_return_context(drakvuf,
                info,
                i.second->target.ret_pid,
                i.second->target.ret_tid,
                i.second->target.ret_rsp))
        {
            task = i.second.get();
            break;
        }

    if (task)
        return task->extracted ? nullptr : task;

    // Don't start new work on plugin begin stop
    if (this->is_stopping())
    {
        PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] Skip on plugin stop\n"
            , info->event_uid
            , info->attached_proc_data.pid, info->attached_proc_data.tid
        );
        return nullptr;
    }

    addr_t handle = drakvuf_get_function_argument(drakvuf, info, 1);
    addr_t fileinfo = drakvuf_get_function_argument(drakvuf, info, 3);
    uint32_t fileinfoclass = drakvuf_get_function_argument(drakvuf, info, 5);

    switch (fileinfoclass)
    {
        case FILE_DISPOSITION_INFORMATION:
        case FILE_DISPOSITION_INFORMATION_EX:
            task = get_task_for_delete(vmi, info, handle, fileinfo, fileinfoclass);
            break;

        case FILE_END_OF_FILE_INFORMATION:
            task = get_task_for_eof(vmi, info, handle, fileinfo);
            break;
    }

    if (task && task->extracted)
        return nullptr;

    return task;
}

task_t* win_fileextractor::writefile_cb_get_task(drakvuf_trap_info_t* info)
{
    vmi_lock_guard vmi(drakvuf);

    // checking the call context
    // if returned from the injected call, then we continue extracting file
    // else we make a new task, or update extracted file
    task_t* task = nullptr;
    for (auto& i: tasks)
        if (drakvuf_check_return_context(drakvuf,
                info,
                i.second->target.ret_pid,
                i.second->target.ret_tid,
                i.second->target.ret_rsp))
        {
            task = i.second.get();
            break;
        }

    addr_t handle = drakvuf_get_function_argument(drakvuf, info, 1);

    if (!task && is_handle_valid(handle))
    {
        if (this->is_stopping())
        {
            PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] Skip on plugin stop\n"
                , info->event_uid
                , info->attached_proc_data.pid, info->attached_proc_data.tid
            );
            return nullptr;
        }

        auto id = make_task_id(info->attached_proc_data.pid, handle);
        // check that tasks not exist - first NtWriteFile call
        // else just get required task from map. Second the following NtWriteFile calls
        if (tasks.find(id) == tasks.end())
        {
            addr_t file = 0;
            auto filename = get_file_name(vmi, info, handle, &file, nullptr);

            if (!file)
            {
                PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] "
                    "Skip on fail to get OBJECT_HEADER_BODY\n"
                    , info->event_uid
                    , info->attached_proc_data.pid, info->attached_proc_data.tid
                );
                return nullptr;
            }

            if (exclude.match(filename))
            {
                print_extraction_exclusion(info, filename);
                return nullptr;
            }

            // create new task
            tasks[id] = std::make_unique<task_t>(handle,
                    filename,
                    task_t::task_reason::write,
                    file);

            // save some process info
            tasks[id]->pid = info->attached_proc_data.pid;
            tasks[id]->ppid = info->attached_proc_data.ppid;
            tasks[id]->process_name = info->proc_data.name;
        }
        task = tasks.find(id)->second.get();
    }

    if (task && task->error)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] [%8zu] [%d:%d] [%d:%d]"
            "Skip on task error state\n"
            , info->event_uid
            , info->attached_proc_data.pid, info->attached_proc_data.tid
            , task->target.ret_pid, (int)task->stage()
        );
        return nullptr;
    }

    return task;
}
/*****************************************************************************
 *                             Public interface                              *
 *****************************************************************************/
win_fileextractor::win_fileextractor(drakvuf_t drakvuf,
    const fileextractor_config* c,
    output_format_t output)
    : pluginex(drakvuf, output)
    , timeout{c->timeout}
    , is32bit(drakvuf_get_page_mode(drakvuf) != VMI_PM_IA32E)
    , dump_folder(c->dump_folder)
    , hash_size(c->hash_size)
    , extract_size(c->extract_size)
    , exclude{c->exclude_file, "[FILEEXTRACTOR]"}
    , format(output)
    , sequence_number()
{
    if (dump_folder == nullptr)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] No dump folder specified\n");
        return;
    }

    if ( !drakvuf_get_kernel_struct_members_array_rva(drakvuf,
            offset_names, this->offsets.size(), this->offsets.data()) )
        throw -1;

    if ( !drakvuf_get_kernel_struct_size(drakvuf,
            "_CONTROL_AREA", &this->control_area_size) )
        throw -1;

    if ( VMI_PM_LEGACY == drakvuf_get_page_mode(drakvuf) )
        this->mmpte_size = 4;
    else
        this->mmpte_size = 8;

    if (this->hash_size)
        this->hash_size = this->hash_size*1024*1024;
    if (this->extract_size)
        this->extract_size = this->extract_size*1024*1024;

    this->queryvolumeinfo_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwQueryVolumeInformationFile");
    this->queryinfo_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwQueryInformationFile");
    this->createsection_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwCreateSection");
    this->close_handle_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwClose");
    this->mapview_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwMapViewOfSection");
    this->unmapview_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwUnmapViewOfSection");
    this->readfile_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwReadFile");
    this->waitobject_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ZwWaitForSingleObject");
    this->exallocatepool_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ExAllocatePoolWithTag");
    this->exfreepool_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "ExFreePoolWithTag");
    this->memcpy_va = drakvuf_kernel_symbol_to_va(drakvuf,
            "RtlCopyMemoryNonTemporal");

    if (!this->queryvolumeinfo_va ||
        !this->queryinfo_va ||
        !this->createsection_va ||
        !this->close_handle_va ||
        !this->mapview_va ||
        !this->unmapview_va ||
        !this->readfile_va ||
        !this->waitobject_va ||
        !this->exallocatepool_va ||
        !this->exfreepool_va ||
        !this->memcpy_va)
    {
        PRINT_DEBUG("[FILEEXTRACTOR] Failed to get function address\n");
        throw -1;
    }

    this->setinformation_hook = createSyscallHook("NtSetInformationFile", &win_fileextractor::setinformation_cb);
    this->writefile_hook = createSyscallHook("NtWriteFile", &win_fileextractor::writefile_cb);
    this->close_hook = createSyscallHook("NtClose", &win_fileextractor::close_cb);
    this->createsection_hook = createSyscallHook("ZwCreateSection", &win_fileextractor::createsection_cb);
    this->createfile_hook = createSyscallHook("NtCreateFile", &win_fileextractor::createfile_cb);
    this->openfile_hook = createSyscallHook("NtOpenFile", &win_fileextractor::openfile_cb);
}

/* NOTE One should run drakvuf loop to restore VM state.
 *
 * The plug-in injects syscalls thus changes the state. So to avoid BSOD
 * one should restore state here. This requires to allow VM to live for a
 * while.
 *
 * Hint: there is no need to wait all files read finish. Just waite every
 * hook and restore state.
 */

bool win_fileextractor::stop_impl()
{
    if (!begin_stop_at)
        begin_stop_at = g_get_real_time() / G_USEC_PER_SEC;

    for (auto& i: tasks)
        if (i.second->stage() != task_t::stage_t::pending && i.second->stage() != task_t::stage_t::finished)
        {
            PRINT_DEBUG(
                "[FILEEXTRACTOR] Pending tasks count: %zu. "
                "pid %d, name '''%s''', stage %d\n"
                , tasks.size()
                , i.second->target.ret_pid, i.second->filename.data()
                , (int)i.second->stage());
            return false;
        }

    //hash calculation and metadata update for still opened tasks
    task_t* task;
    for (auto& i: tasks)
    {
        task = i.second.get();
        if (!task->error)
        {
            calc_checksum(*task);
            update_file_metadata(nullptr, *task);
            print_plugin_close_information(nullptr, *task);
        }
    }

    return true;
}

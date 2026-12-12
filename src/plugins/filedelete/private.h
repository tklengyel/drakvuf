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

#ifndef FILEDELETE_PRIVATE_H
#define FILEDELETE_PRIVATE_H

#define FILE_DISPOSITION_INFORMATION 13
#define FILE_DISPOSITION_INFORMATION_EX 64
#define FILE_DISPOSITION_DELETE 0x1
#define FILE_DELETE_ON_CLOSE 0x1000
// Bound on the subsection chain of one control area (a cycle in a damaged chain must end)
#define MAX_SUBSECTIONS 0x10000
// _MMPTE_TRANSITION / _MMPTE_PROTOTYPE bits of a PTE that is not valid
#define MMPTE_PROTOTYPE (1ULL << 10)
#define MMPTE_TRANSITION (1ULL << 11)

namespace filedelete_ns
{

enum offset
{
    FILE_OBJECT_TYPE,
    FILE_OBJECT_FLAGS,
    FILE_OBJECT_FILENAME,
    FILE_OBJECT_SECTIONOBJECTPOINTER,
    SECTIONOBJECTPOINTER_DATASECTIONOBJECT,
    SECTIONOBJECTPOINTER_SHAREDCACHEMAP,
    SECTIONOBJECTPOINTER_IMAGESECTIONOBJECT,
    CONTROL_AREA_SEGMENT,
    SEGMENT_CONTROLAREA,
    SEGMENT_SIZEOFSEGMENT,
    SEGMENT_TOTALNUMBEROFPTES,
    SUBSECTION_NEXTSUBSECTION,
    SUBSECTION_SUBSECTIONBASE,
    SUBSECTION_PTESINSUBSECTION,
    SUBSECTION_CONTROLAREA,
    SUBSECTION_STARTINGSECTOR,
    OBJECT_HEADER_BODY,
    OBJECT_HEADER_HANDLE_COUNT,
    __OFFSET_MAX
};

extern const char* offset_names[__OFFSET_MAX][2];

struct createfile_ret_info
{
    vmi_pid_t pid;
    uint32_t tid;
    uint64_t rsp;

    addr_t handle;

    filedelete* f;
};

/************************
 * # For filedelete 2
 ************************/

enum file_object_flags
{
    FO_FILE_OPEN                    = 0x00000001,
    FO_SYNCHRONOUS_IO               = 0x00000002,
    FO_ALERTABLE_IO                 = 0x00000004,
    FO_NO_INTERMEDIATE_BUFFERING    = 0x00000008,
    FO_WRITE_THROUGH                = 0x00000010,
    FO_SEQUENTIAL_ONLY              = 0x00000020,
    FO_CACHE_SUPPORTED              = 0x00000040,
    FO_NAMED_PIPE                   = 0x00000080,
    FO_STREAM_FILE                  = 0x00000100,
    FO_MAILSLOT                     = 0x00000200,
    FO_GENERATE_AUDIT_ON_CLOSE      = 0x00000400,
    FO_DIRECT_DEVICE_OPEN           = 0x00000800,
    FO_FILE_MODIFIED                = 0x00001000,
    FO_FILE_SIZE_CHANGED            = 0x00002000,
    FO_CLEANUP_COMPLETE             = 0x00004000,
    FO_TEMPORARY_FILE               = 0x00008000,
    FO_DELETE_ON_CLOSE              = 0x00010000,
    FO_OPENED_CASE_SENSITIVE        = 0x00020000,
    FO_HANDLE_CREATED               = 0x00040000,
    FO_FILE_FAST_IO_READ            = 0x00080000,
    FO_RANDOM_ACCESS                = 0x00100000,
    FO_FILE_OPEN_CANCELLED          = 0x00200000,
    FO_VOLUME_OPEN                  = 0x00400000,
    FO_REMOTE_ORIGIN                = 0x01000000,
    FO_DISALLOW_EXCLUSIVE           = 0x02000000,
    FO_SKIP_SET_EVENT               = 0x04000000,
    FO_SKIP_SET_FAST_IO             = 0x08000000,
    FO_INDIRECT_WAIT_OBJECT         = 0x10000000,
    FO_SECTION_MINSTORE_TREATMENT   = 0x20000000,
};

struct wrapper_t
{
    filedelete* f;
    bool is32bit;
    // The thread's registers as this plugin changes them in the current callback (set with drakvuf_set_registers)
    x86_registers_t regs;

    handle_t handle;
    char* filename;                     // of the handle when the injection started (g_strdup)
    file_extraction_reason_t reason;
    uint64_t fo_flags;
    uint64_t file_size;
    uint64_t file_offset;
    uint64_t bytes_to_read;
    handle_t section_handle;
    addr_t view_base;
    bool finish_status;
    void* buffer;

    vmi_pid_t target_pid;
    uint32_t target_tid;
    addr_t target_rsp;

    addr_t eprocess_base;

    x86_registers_t saved_regs;

    int curr_sequence_number;

    union
    {
        struct
        {
            addr_t out;
        } queryvolumeinfo;

        struct
        {
            addr_t out;
        } queryinfo;

        struct
        {
            addr_t handle;
        } createsection;

        struct
        {
            addr_t base;
            addr_t size;
        } mapview;

        struct
        {
            size_t bytes_read;
            addr_t out;
            addr_t io_status_block;
        } readfile;
    };

    drakvuf_trap_t* bp;

    addr_t pool;
};

struct IO_STATUS_BLOCK_32
{
    uint32_t status;
    uint32_t info;
} __attribute__((packed));

struct IO_STATUS_BLOCK_64
{
    uint64_t status;
    uint64_t info;
} __attribute__((packed));

constexpr static uint32_t STATUS_SUCCESS = 0;
constexpr static uint32_t STATUS_PENDING = 0x103;
constexpr static uint32_t STATUS_END_OF_FILE = 0xC0000011;

struct _LARGE_INTEGER
{
    uint64_t QuadPart;
} __attribute__((packed));

// NOTE The size of structure should be 0x18
#define FileStandardInformation 5
struct FILE_STANDARD_INFORMATION
{
    uint64_t allocation_size;
    uint64_t end_of_file;
    uint32_t number_of_links;
    uint8_t  delete_pending;
    uint8_t  directory;
    uint16_t  dummy;
} __attribute__((packed));

#define FileFsDeviceInformation 4
struct FILE_FS_DEVICE_INFORMATION
{
    uint32_t device_type;
    uint32_t characteristics;
} __attribute__((packed));

static const uint64_t BYTES_TO_READ = 0x10000;

/**************************************
 * ## Callbacks for injected functions
 *************************************/
event_response_t exfreepool_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
event_response_t waitobject_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
event_response_t exallocatepool_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
event_response_t queryvolumeinfo_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
event_response_t queryinfo_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
event_response_t injected_createsection_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
event_response_t close_handle_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
event_response_t mapview_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
event_response_t unmapview_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
event_response_t memcpy_cb(drakvuf_t drakvuf, drakvuf_trap_info_t* info);

/***************************
 * ## Helpers for injection
 ***************************/
bool inject_free_pool(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, wrapper_t* injector);
bool inject_allocate_pool(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, wrapper_t* injector);
bool inject_waitobject(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, wrapper_t* injector);
bool inject_queryvolumeinfo(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, wrapper_t* injector);
bool inject_queryinfo(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, wrapper_t* injector);
bool inject_createsection(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, wrapper_t* injector);
bool inject_close_handle(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, wrapper_t* injector);
bool inject_mapview(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, wrapper_t* injector);
bool inject_unmapview(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, wrapper_t* injector);
bool inject_memcpy(drakvuf_t drakvuf, drakvuf_trap_info_t* info, vmi_instance_t vmi, wrapper_t* injector);

/********************
 *  ## Other helpers
 ********************/
void free_resources(drakvuf_t drakvuf, drakvuf_trap_info_t* info);
void free_pool(std::map<addr_t, bool>& pools, addr_t va);
addr_t find_pool(std::map<addr_t, bool>& pools);

}

#endif // FILEDELETE_PRIVATE_H

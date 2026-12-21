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
#include <ctype.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include <string.h>
#include <unistd.h>
#include <exception>
#include <memory>
#include <filesystem>
#include <map>
#include <set>
#include <vector>

#include "drakvuf.h"
#include "exitcodes.h"

static int is_interrupted = 0;
static std::unique_ptr<drakvuf_c> drakvuf;

static void close_handler(int signal)
{
    is_interrupted = signal;
    if (drakvuf) drakvuf->interrupt(signal);
}

static void timeout_handler(int signal)
{
    (void)signal;
    close_handler(SIGDRAKVUFTIMEOUT);
}

static void clear_interrupt()
{
    close_handler(0); // clear
}

/* The plugins run during write-file and the injection: stop them before exiting on a failure there */
static int stop_plugins_and_exit(const bool* plugin_list, int exit_code)
{
    PRINT_DEBUG("Stopping plugins after a failed injection\n");
    drakvuf->stop_plugins(plugin_list);
    return exit_code;
}

/*
 * The injector ends its loop with SIGINT when it is done. With plugins running during the injection, any
 * other value means something else (e.g. a libdrakvuf error) stopped the loop: report it as a failed
 * injection instead of clearing it later.
 */
static injector_status_t check_injection_loop_end(injector_status_t ret)
{
    if (ret != INJECTOR_SUCCEEDED || is_interrupted)
        return ret;
    int injection_irq = drakvuf->is_interrupted();
    if (!injection_irq || injection_irq == SIGINT)
        return ret;
    fprintf(stderr, "Injection loop was interrupted (%d)\n", injection_irq);
    return INJECTOR_FAILED;
}

/* --exit-injection-thread: a timeout only means the helper thread did not exit in time, the analysis goes on */
static void exit_injection_thread_if_requested(bool requested, vmi_pid_t injection_pid, uint32_t injection_thread,
    int injection_timeout)
{
    if (!requested)
        return;
    drakvuf->exit_thread(injection_pid, injection_thread, injection_timeout);
    if (is_interrupted == SIGDRAKVUFTIMEOUT)
    {
        fprintf(stderr, "Warning: exiting the injection thread timed out\n");
        clear_interrupt();
    }
}

static inline bool disable_plugin(char* _optarg, bool* plugin_list)
{
    for (int i=0; i<__DRAKVUF_PLUGIN_LIST_MAX; i++)
    {
        if (!strcmp(_optarg, drakvuf_plugin_names[i]))
        {
            plugin_list[i] = false;
            return true;
        }
    }

    return false;
}

static inline void disable_all_plugins(bool* plugin_list)
{
    for (int i = 0; i < __DRAKVUF_PLUGIN_LIST_MAX; i++)
        plugin_list[i] = false;
}

static inline bool enable_plugin(char* _optarg, bool* plugin_list, bool* disabled_all)
{
    if (!*disabled_all)
    {
        disable_all_plugins(plugin_list);
        *disabled_all = true;
    }
    for (int i = 0; i < __DRAKVUF_PLUGIN_LIST_MAX; i++)
    {
        if (!strcmp(_optarg, drakvuf_plugin_names[i]))
        {
            plugin_list[i] = true;
            return true;
        }
    }
    return false;
}

static void print_usage()
{
    fprintf(stderr, "Required input:\n"
        "\t -r, --json-kernel <path to json>\n"
        "\t                           The OS kernel's json profile\n"
        "\t -d <domain ID or name>    The domain's ID or name\n"
        "Optional inputs:\n"
        "\t -l                        Use libvmi.conf\n"
        "\t -k <kpgd value>           Use provided KPGD value for faster and more robust startup (advanced)\n"
        "\t -i <injection pid>        The PID of the process to hijack for injection\n"
        "\t -I <injection thread>     The ThreadID in the process to hijack for injection (requires -i)\n"
        "\t -e <injection_cmd>        The executable to start with injection\n"
        "\t -c <current_working_dir>  The current working directory for injected executable\n"
        "\t --exit-injection-thread   Exit injection thread after process injection complete\n"
        "\t -m <inject_method>        The injection method: [WIN]  : createproc, shellexec, shellcode, doppelganging\n"
        "\t                                               : [LINUX]: execproc -> execlp(), linuxshellcode \n"
        "\t --write-file <src> <dst>  Copy host file <src> into running VM's path <dst> (writefile injection method)\n"
        "\t                           Can be used multiple times to copy multiple files\n"
        "\t --write-file-timeout <seconds>\n"
        "\t                           write-file timeout (in seconds, default: 0 == no timeout, requires --write-file)\n"
        "\t -f <args for exec>        Additional args for exec() (requires -m execproc or -m shellexec)\n"
        "\t -V <shellexec verb>       Verb for ShellExecute (e.g. runas for elevation into Administrator rights)\n"
        "\t -g                        Search required for injection functions in all processes\n"
        "\t -j, --injection-timeout <seconds>\n"
        "\t                           Injection timeout (in seconds, 0 == no timeout)\n"
        "\t -C                        Enable context based views\n"
        "\t --context-process         Process to be monitored in context based views (requires -C)\n"
        "\t                           (e.g.: Name, :PID, Name:PID)\n"
        "\t --terminate               Terminate injected process\n"
        "\t --termination-timeout     Timeout to wait for process termination (in seconds)\n"
        "\t -t <timeout>              Timeout (in seconds)\n"
        "\t -o <format>               Output format (default, csv, kv, or json)\n"
        "\t -x <plugin>               Don't activate the specified plugin\n"
        "\t --wait-stop-plugins <timeout>\n"
        "\t                           Wait for plugins to stop before termination loop\n"
        "\t -a <plugin>               Activate the specified plugin\n"
        "\t -p                        Leave domain paused after DRAKVUF exits\n"
        "\t -F, --fast-singlestep     Enable fast singlestepping (requires Xen 4.14+)\n"
        "\t --traps-ttl <ttl value>   Maximum number of times trap can be triggered in 10sec period. Protects against api hammering.\n"
        "\t --ignore-pid <PID>        Ignore events from process with PID (can be repeated multiple times).\n"
        "\t --enable-active-callback-check\n"
        "\t                           The check prevents events processing until function call injection finish.\n"
        "\t --lazy-disarm <hits>\n"
        "\t                           Keep a breakpoint armed after its last trap is removed, until it gets <hits>\n"
        "\t                           hits without traps or its page is accessed as data; saves re-arming\n"
        "\t                           breakpoints that get a new trap soon (return traps). 0: off (default)\n"
        "\t --qmp-socket <path>\n"
        "\t                           Socket of a QMP monitor of the device model that is DRAKVUF's alone\n"
        "\t                           (QEMU: -chardev socket,id=c,path=<path>,server=on,wait=off -mon chardev=c,mode=control).\n"
        "\t                           Plugins that talk to the device model use it instead of libxl's monitor.\n"
        "\t                           A device model that reports its writes to guest memory (QEMU with\n"
        "\t                           xen-dm-write-watch) is followed through it: breakpoints stay correct\n"
        "\t                           on pages that the guest fills by device I/O\n"
#if defined(ENABLE_PLUGIN_FILEDELETE) || defined(ENABLE_PLUGIN_FILEEXTRACTOR)
        "\t -D <file dump folder>     Folder where extracted files should be stored at\n"
#endif
#ifdef ENABLE_PLUGIN_FILEDELETE
        "\t -M                        Dump new or modified files also (requires -D)\n"
        "\t -n                        Use extraction method based on function injection (requires -D)\n"
#endif
#ifdef ENABLE_PLUGIN_FILEEXTRACTOR
        "\t --fileextractor-timeout <timeout>\n"
        "\t                           Timeout (in seconds) to finish file extractions\n"
        "\t --fileextractor-max-size-hash <size>\n"
        "\t                           Max file size (in MB) to calculate hash\n"
        "\t --fileextractor-max-size-extract <size>\n"
        "\t                           Max file size (in MB) to extract\n"
        "\t --fileextractor-exclude-list <file name filter>\n"
        "\t                           File with list of file name regexps to exclude from extracting\n"
#endif
#ifdef ENABLE_PLUGIN_SOCKETMON
        "\t -T, --json-tcpip <path to json>\n"
        "\t                           The JSON profile for tcpip.sys\n"
#endif
#ifdef ENABLE_PLUGIN_CPUIDMON
        "\t -s                        Hide Hypervisor bits and signature in CPUID\n"
#endif
#ifdef DRAKVUF_DEBUG
        "\t -v, --verbose             Turn on verbose (debug) output\n"
#endif
#ifdef ENABLE_PLUGIN_SYSCALLS
        "\t -S, --syscall-hooks-list <syscalls filter>\n"
        "\t                           File with list of syscalls for trap in syscalls plugin (trap all if parameter is absent)\n"
        "\t --disable-sysret          Do not monitor syscall results\n"
#endif
#ifdef ENABLE_PLUGIN_PROCMON
        "\t -q, --procmon-envs-list <procmon filter>\n"
        "\t                           File with list of environment variables for printing in procmon\n"
#endif
#ifdef ENABLE_PLUGIN_BSODMON
        "\t -b                        Exit from execution as soon as a BSoD is detected\n"
        "\t --bsodmon-ignore-stop\n"
        "\t                           Prevent bsodmon from stopping with other plugins\n"
        "\t --crashdump-dir <directory>\n"
        "\t                           Where to store OS crash dumps\n"
#endif
        "\t -w, --json-wow <path to json>\n"
        "\t                           The JSON profile for WoW64 NTDLL\n"
#if defined(ENABLE_PLUGIN_CLIPBOARDMON) || defined(ENABLE_PLUGIN_SSDTMON)
        "\t -W, --json-win32k <path to json>\n"
        "\t                           The JSON profile for win32k.sys\n"
#endif
        "\t --json-sspicli <path to json>\n"
        "\t                           The JSON profile for sspicli.dll\n"
        "\t --json-kernel32 <path to json>\n"
        "\t                           The JSON profile for kernel32.dll\n"
        "\t --json-kernelbase <path to json>\n"
        "\t                           The JSON profile for KernelBase.dll\n"
        "\t --json-wow-kernel32 <path to json>\n"
        "\t                           The JSON profile for SysWOW64/kernel32.dll\n"
        "\t --json-ntdll <path to json>\n"
        "\t                           The JSON profile for ntdll.dll\n"
        "\t --json-iphlpapi <path to json>\n"
        "\t                           The JSON profile for iphlpapi.dll\n"
#if defined(ENABLE_PLUGIN_WMIMON) || defined(ENABLE_PLUGIN_LINKMON) || defined(ENABLE_PLUGIN_FILETRACER)
        "\t --json-ole32 <path to json>\n"
        "\t                           The JSON profile for ole32.dll\n"
#endif
#ifdef ENABLE_PLUGIN_WMIMON
        "\t --json-mpr <path to json>\n"
        "\t                           The JSON profile for mpr.dll\n"
        "\t --json-wow-ole32 <path to json>\n"
        "\t                           The JSON profile for SysWOW64/ole32.dll\n"
        "\t --json-combase <path to json>\n"
        "\t                           The JSON profile for combase.dll\n"
#endif
#ifdef ENABLE_PLUGIN_MEMDUMP
        "\t --memdump-dir <directory>\n"
        "\t                           Where to store memory dumps\n"
        "\t --json-clr <path to json>\n"
        "\t                           The JSON profile for 32 bit clr.dll\n"
        "\t --json-clr-64 <path to json>\n"
        "\t                           The JSON profile for 64 bit clr.dll\n"
        "\t --json-mscorwks <path to json>\n"
        "\t                           The JSON profile for mscorewks.dll\n"
        "\t --memdump-disable-free-vm\n"
        "\t                           Disable hook on NtFreeVirtualMemory\n"
        "\t --memdump-disable-protect-vm\n"
        "\t                           Disable hook on NtProtectVirtualMemory\n"
        "\t --memdump-disable-write-vm\n"
        "\t                           Disable hook on NtWriteVirtualMemory\n"
        "\t --memdump-disable-terminate-proc\n"
        "\t                           Disable hook on NtTerminateProcess\n"
        "\t --memdump-disable-create-thread\n"
        "\t                           Disable hook on NtCreateThreadEx\n"
        "\t --memdump-disable-set-thread\n"
        "\t                           Disable hook on NtSetInformationThread\n"
#endif
#if defined(ENABLE_PLUGIN_MEMDUMP) || defined(ENABLE_PLUGIN_APIMON) || defined(ENABLE_PLUGIN_RPCMON)
        "\t --dll-hooks-list <file>\n"
        "\t                           List of DLL functions to be hooked (see wiki)\n"
        "\t --userhook-no-addr\n"
        "\t                           Stop printing addresses of string arguments in apimon and memdump\n"
        "\t --userhook-injection-mode\n"
        "\t                           Use MmCopyVirtualMemory injection instead of PF injection in userhooks\n"
        "\t --userhook-target-process <process name>\n"
        "\t                           Only hook the processes with this name and their descendants (can be repeated multiple times)\n"
#endif
#if defined(ENABLE_PLUGIN_PROCDUMP) || defined(ENABLE_PLUGIN_PROCDUMP2)
        "\t --procdump-timeout <timeout>\n"
        "\t                           Timeout (in seconds) to finish process memory dumps\n"
        "\t --procdump-dir <directory>\n"
        "\t                           Where to store processes dumps\n"
        "\t --compress-procdumps\n"
        "\t                           Controls compression of processes dumps on disk\n"
        "\t --json-hal <path to json>\n"
        "\t                           The JSON profile for hal.dll\n"
#endif
#ifdef ENABLE_PLUGIN_PROCDUMP2
        "\t --procdump-disable-dump-on-finish\n"
        "\t                           Disable dumping of injected process memory upon completion of monitoring\n"
        "\t --procdump-new-processes-on-finish\n"
        "\t                           Dump memory for all new processes upon completion of monitoring\n"
        "\t --procdump-disable-kideliverapc-hook\n"
        "\t                           Disables hook on KiDeliverApc\n"
        "\t --procdump-disable-kedelayexecutionthread-hook\n"
        "\t                           Disables hook on KeDelayExecutionThread\n"
        "\t --procdump-exclude-list <file name filter>\n"
        "\t                           File with list of process name regexes to exclude from dumping\n"
        "\t --procdump-use-maple-tree\n"
        "\t                           Extract VMAs from maple tree (linux kernel 6.1+) \n"
#endif
#ifdef ENABLE_PLUGIN_CODEMON
        "\t --codemon-dump-dir <directory>\n"
        "\t                           Folder where to store page/vad dumps (path)\n"
        "\t --codemon-filter-executable <filename>\n"
        "\t                           Limit the output to events regarding this file\n"

        "\t --codemon-log-everything\n"
        "\t                           Enables logging (to shell) of pagefaults and writefaults. Additionally, logs of analysed pages can be printed regardless if malware was detected or not\n"
        "\t --codemon-dump-vad\n"
        "\t                           By default only page sized memory areas are dumped. By setting this flag whole VAD nodes can be dumped instead\n"
        "\t --codemon-analyse-system-dll-vad\n"
        "\t                           Enforces the analysis of vads, which names (paths of mapped dlls / exes) contain System32 or SysWOW64\n"
        "\t --codemon-default-benign\n"
        "\t                           By default we assume everything to be malware. If this flag is enabled we assume all analysed memory areas to be goodware instead. This flag should be just set if a classifier is integrated\n"
#endif
#ifdef ENABLE_PLUGIN_EXPLOITMON
        "\t --exploitmon-kernel2user-detect\n"
        "\t                           Detect kernel thread execution in user mode. This degrades performance.\n"
#endif
#ifdef ENABLE_PLUGIN_IPT
        "\t --ipt-dir <directory>\n"
        "\t                           Where to store data recorded with Intel Processor Trace\n"
        "\t --ipt-trace-os\n"
        "\t                           Enable IPT tracing in ring 0\n"
        "\t --ipt-trace-user\n"
        "\t                           Enable IPT tracing in ring > 0\n"
#endif
#ifdef ENABLE_PLUGIN_HIDSIM
        "\t --hid-template <path to template>\n"
        "\t                           The template specifying the HID events to simulate. If not specified, the mouse will move randomly\n"
        "\t                           The HID events in the template will be replayed in a loop.\n"
        "\t --hid-monitor-gui\n"
        "\t                           Monitor the GUI to try to detect clickable buttons. This requires the presence of a win32k-profile, which has to be specified via -W\n"
        "\t --hid-random-clicks\n"
        "\t                           Inject random clicks and double clicks, if no template is specified. Spares the bottom-left 20 percent of the screen\n"
#endif
#ifdef ENABLE_PLUGIN_ROOTKITMON
        "\t --json-fwpkclnt <path to json>\n"
        "\t                           The JSON profile for fwpkclnt.sys\n"
        "\t --json-fltmgr <path to json>\n"
        "\t                           The JSON profile for fltmgr.sys\n"
        "\t --json-ci <path to json>\n"
        "\t                           The JSON profile for ci.dll\n"
#endif
#ifdef ENABLE_PLUGIN_CALLBACKMON
        "\t --json-netio <path to json>\n"
        "\t                           The JSON profile for netio.sys\n"
        "\t --json-ndis <path to json>\n"
        "\t                           The JSON profile for ndis.sys\n"
#endif
#ifdef ENABLE_PLUGIN_DKOMMON
        "\t --json-services <path to json>\n"
        "\t                           The JSON profile for services.exe\n"
#endif
#ifdef ENABLE_PLUGIN_UNIXSOCKETMON
        "\t --unixsocketmon-max-size-print <size>\n"
        "\t                           Max message size (in bytes) to print\n"
#endif
#ifdef ENABLE_PLUGIN_REBOOTMON
        "\t --rebootmon-abort-on-power-off\n"
        "\t                           Exit from execution as soon as we detect power off\n"
#endif
        "\t --libdrakvuf-not-get-userid\n"
        "\t                           Don't collect user id in get process data\n"
        "\t -h, --help                Show this help\n"
    );
}

static int run(int argc, char** argv)
{
    int c;
    int timeout = 0;
    uint64_t limited_traps_ttl = UNLIMITED_TTL;
    char const* injection_cmd = nullptr;
    char const* injection_cwd = nullptr;
    bool exit_injection_thread = false;
    std::map<std::filesystem::path, std::filesystem::path> write_files;
    injection_method_t injection_method = INJECT_METHOD_CREATEPROC;
    int injection_timeout = 0;
    int write_file_timeout = 0;
    bool injection_global_search = false;
    char* domain = nullptr;
    char* json_kernel_path = nullptr;
    char* json_wow_path = nullptr;
    char* binary_path = nullptr;
    char* target_process = nullptr;
    char* shellexec_verb = nullptr;
    vmi_pid_t injection_pid = -1;
    uint32_t injection_thread = 0;
    output_format_t output = OUTPUT_DEFAULT;
    bool plugin_list[] = {[0 ... __DRAKVUF_PLUGIN_LIST_MAX-1] = 1};
    bool wait_stop_plugins = false;
    int wait_stop_plugins_timeout = 0;
    bool leave_paused = false;
    bool libvmi_conf = false;
    bool fast_singlestep = false;
    addr_t kpgd = 0;
    auto terminated_processes = std::make_shared<std::unordered_map<vmi_pid_t, bool>>();
    plugins_options options =
    {
        .procdump_on_finish = std::make_shared<vmi_pid_t>(0),
        .terminated_processes = terminated_processes,
    };
    bool disabled_all = false; // Used to disable all plugin once
    std::vector<const char*> args;
    bool terminate = false;
    int termination_timeout = 20;
    bool context_based_interception = false;
    GSList* context_processes = NULL;
    bool procdump_on_finish = true;
    bool libdrakvuf_get_userid = true;
    std::set<uint64_t> ignored_processes;
    bool enable_active_callback_check = false;
    uint32_t lazy_disarm_hits = 0;
    const char* qmp_socket = nullptr;

#ifdef ENABLE_PLUGIN_BSODMON
    bool bsodmon_ignore_stop = false;
#endif

    eprint_current_time();

    fprintf(stderr, "%s v%s Copyright (C) 2014-2024 Tamas K Lengyel\n",
        PACKAGE_NAME, PACKAGE_VERSION);

    if ( __DRAKVUF_PLUGIN_LIST_MAX == 0 )
    {
        eprint_current_time();
        fprintf(stderr, "No plugins have been enabled, nothing to do!\n");
        return drakvuf_exit_code_t::FAIL;
    }

    enum
    {
        opt_json_sspicli = 1000,
        opt_json_kernel32,
        opt_json_kernelbase,
        opt_json_wow_kernel32,
        opt_json_ntdll,
        opt_json_iphlpapi,
        opt_json_mpr,
        opt_json_ole32,
        opt_json_wow_ole32,
        opt_json_combase,
        opt_memdump_dir,
        opt_memdump_disable_free_vm,
        opt_memdump_disable_protect_vm,
        opt_memdump_disable_write_vm,
        opt_memdump_disable_terminate_proc,
        opt_memdump_disable_create_thread,
        opt_memdump_disable_set_thread,
        opt_memdump_disable_shellcode_detect,
        opt_dll_hooks_list,
        opt_fileextractor_timeout,
        opt_fileextractor_hash,
        opt_fileextractor_extract,
        opt_fileextractor_exclude_list,
        opt_procdump_timeout,
        opt_procdump_dir,
        opt_compress_procdumps,
        opt_procdump_compression_method,
        opt_procdump_use_maple_tree,
        opt_procdump_disable_dump_on_finish,
        opt_procdump_new_processes_on_finish,
        opt_procdump_disable_kideliverapc_hook,
        opt_procdump_disable_kedelayexecutionthread_hook,
        opt_procdump_exclude_list,
        opt_json_clr,
        opt_json_clr_64,
        opt_json_mscorwks,
        opt_disable_sysret,
        opt_userhook_no_addr,
        opt_userhook_injection_mode,
        opt_userhook_target_process,
        opt_terminate,
        opt_termination_timeout,
        opt_traps_ttl,
        opt_wait_stop_plugins,
        opt_codemon_dump_dir,
        opt_codemon_filter_executable,
        opt_codemon_log_everything,
        opt_codemon_dump_vad,
        opt_codemon_analyse_system_dll_vad,
        opt_codemon_default_benign,
        opt_context_interception_processes,
        opt_exploitmon_kernel2user_detect,
        opt_ipt_dir,
        opt_ipt_trace_os,
        opt_ipt_trace_user,
        opt_write_file,
        opt_write_file_timeout,
        opt_objmon_disable_create_hook,
        opt_objmon_disable_duplicate_hook,
        opt_hidsim_template,
        opt_hidsim_monitor_gui,
        opt_hidsim_random_clicks,
        opt_rootkitmon_json_fwpkclnt,
        opt_rootkitmon_json_fltmgr,
        opt_rootkitmon_json_ci,
        opt_dkommon_json_services,
        opt_callbackmon_json_netio,
        opt_callbackmon_json_ndis,
        opt_json_hal,
        opt_libdrakvuf_not_get_userid,
        opt_ignore_pid,
        opt_bsodmon_ignore_stop,
        opt_crashdump_dir,
        opt_enable_active_callback_check,
        opt_lazy_disarm,
        opt_qmp_socket,
        opt_exit_injection_thread,
        opt_unixsocketmon_max_size,
        opt_rebootmon_abort_on_power_off,
    };
    const option long_opts[] =
    {
        {"json-kernel", required_argument, NULL, 'r'},
        {"json-kernel32", required_argument, NULL, opt_json_kernel32},
        {"json-kernelbase", required_argument, NULL, opt_json_kernelbase},
        {"json-sspicli", required_argument, NULL, opt_json_sspicli},
        {"json-tcpip", required_argument, NULL, 'T'},
        {"json-win32k", required_argument, NULL, 'W'},
        {"json-wow", required_argument, NULL, 'w'},
        {"json-wow-kernel32", required_argument, NULL, opt_json_wow_kernel32},
        {"json-ntdll", required_argument, NULL, opt_json_ntdll},
        {"json-iphlpapi", required_argument, NULL, opt_json_iphlpapi},
        {"json-mpr", required_argument, NULL, opt_json_mpr},
        {"injection-timeout", required_argument, NULL, 'j'},
        {"terminate", no_argument, NULL, opt_terminate},
        {"termination-timeout", required_argument, NULL, opt_termination_timeout},
        {"verbose", no_argument, NULL, 'v'},
        {"help", no_argument, NULL, 'h'},
        {"json-ole32", required_argument, NULL, opt_json_ole32},
        {"json-wow-ole32", required_argument, NULL, opt_json_wow_ole32},
        {"json-combase", required_argument, NULL, opt_json_combase},
        {"memdump-dir", required_argument, NULL, opt_memdump_dir},
        {"memdump-disable-free-vm", no_argument, NULL, opt_memdump_disable_free_vm},
        {"memdump-disable-protect-vm", no_argument, NULL, opt_memdump_disable_protect_vm},
        {"memdump-disable-write-vm", no_argument, NULL, opt_memdump_disable_write_vm},
        {"memdump-disable-terminate-proc", no_argument, NULL, opt_memdump_disable_terminate_proc},
        {"memdump-disable-create-thread", no_argument, NULL, opt_memdump_disable_create_thread},
        {"memdump-disable-set-thread", no_argument, NULL, opt_memdump_disable_set_thread},
        {"memdump-disable-shellcode-detect", no_argument, NULL, opt_memdump_disable_shellcode_detect},
        {"dll-hooks-list", required_argument, NULL, opt_dll_hooks_list},
        {"fileextractor-timeout", required_argument, NULL, opt_fileextractor_timeout},
        {"fileextractor-max-size-hash", required_argument, NULL, opt_fileextractor_hash},
        {"fileextractor-max-size-extract", required_argument, NULL, opt_fileextractor_extract},
        {"fileextractor-exclude-list", required_argument, NULL, opt_fileextractor_exclude_list},
        {"procdump-timeout", required_argument, NULL, opt_procdump_timeout},
        {"procdump-dir", required_argument, NULL, opt_procdump_dir},
        {"compress-procdumps", no_argument, NULL, opt_compress_procdumps},
        {"procdump-compression-method",  required_argument, NULL, opt_procdump_compression_method},
        {"procdump-use-maple-tree", no_argument, NULL, opt_procdump_use_maple_tree},
        {"procdump-disable-dump-on-finish", no_argument, NULL, opt_procdump_disable_dump_on_finish},
        {"procdump-new-processes-on-finish", no_argument, NULL, opt_procdump_new_processes_on_finish},
        {"procdump-disable-kideliverapc-hook", no_argument, NULL, opt_procdump_disable_kideliverapc_hook},
        {"procdump-disable-kedelayexecutionthread-hook", no_argument, NULL, opt_procdump_disable_kedelayexecutionthread_hook},
        {"procdump-exclude-list", required_argument, NULL, opt_procdump_exclude_list},
        {"json-clr", required_argument, NULL, opt_json_clr},
        {"json-clr-64", required_argument, NULL, opt_json_clr_64},
        {"json-mscorwks", required_argument, NULL, opt_json_mscorwks},
        {"syscall-hooks-list", required_argument, NULL, 'S'},
        {"procmon-envs-list", required_argument, NULL, 'q'},
        {"disable-sysret", no_argument, NULL, opt_disable_sysret},
        {"userhook-no-addr", no_argument, NULL, opt_userhook_no_addr},
        {"userhook-injection-mode", no_argument, NULL, opt_userhook_injection_mode},
        {"userhook-target-process", required_argument, NULL, opt_userhook_target_process},
        {"fast-singlestep", no_argument, NULL, 'F'},
        {"traps-ttl", required_argument, NULL, opt_traps_ttl},
        {"wait-stop-plugins", required_argument, NULL, opt_wait_stop_plugins},
        {"codemon-dump-dir", required_argument, NULL, opt_codemon_dump_dir},
        {"codemon-filter-executable", required_argument, NULL, opt_codemon_filter_executable},
        {"codemon-log-everything", no_argument, NULL, opt_codemon_log_everything},
        {"codemon-dump-vad", no_argument, NULL, opt_codemon_dump_vad},
        {"codemon-analyse-system-dll-vad", no_argument, NULL, opt_codemon_analyse_system_dll_vad},
        {"codemon-default-benign", no_argument, NULL, opt_codemon_default_benign},
        {"context-based-interception", no_argument, NULL, 'C'},
        {"context-process", required_argument, NULL, opt_context_interception_processes},
        {"exploitmon-kernel2user-detect", no_argument, NULL, opt_exploitmon_kernel2user_detect},
        {"ipt-dir", required_argument, NULL, opt_ipt_dir},
        {"ipt-trace-os", no_argument, NULL, opt_ipt_trace_os},
        {"ipt-trace-user", no_argument, NULL, opt_ipt_trace_user},
        {"write-file", required_argument, NULL, opt_write_file},
        {"write-file-timeout", required_argument, NULL, opt_write_file_timeout},
        {"objmon-disable-create-hook", no_argument, NULL, opt_objmon_disable_create_hook},
        {"objmon-disable-duplicate-hook", no_argument, NULL, opt_objmon_disable_duplicate_hook},
        {"hid-template", required_argument, NULL, opt_hidsim_template},
        {"hid-monitor-gui", no_argument, NULL, opt_hidsim_monitor_gui},
        {"hid-random-clicks", no_argument, NULL, opt_hidsim_random_clicks},
        {"json-fwpkclnt", required_argument, NULL, opt_rootkitmon_json_fwpkclnt},
        {"json-fltmgr", required_argument, NULL, opt_rootkitmon_json_fltmgr},
        {"json-ci", required_argument, NULL, opt_rootkitmon_json_ci},
        {"json-netio", required_argument, NULL, opt_callbackmon_json_netio},
        {"json-ndis", required_argument, NULL, opt_callbackmon_json_ndis},
        {"json-services", required_argument, NULL, opt_dkommon_json_services},
        {"json-hal", required_argument, NULL, opt_json_hal},
        {"libdrakvuf-not-get-userid", no_argument, NULL, opt_libdrakvuf_not_get_userid},
        {"ignore-pid", required_argument, NULL, opt_ignore_pid},
        {"bsodmon-ignore-stop", no_argument, NULL, opt_bsodmon_ignore_stop},
        {"crashdump-dir", required_argument, NULL, opt_crashdump_dir},
        {"enable-active-callback-check", no_argument, NULL, opt_enable_active_callback_check},
        {"lazy-disarm", required_argument, NULL, opt_lazy_disarm},
        {"qmp-socket", required_argument, NULL, opt_qmp_socket},
        {"exit-injection-thread", no_argument, NULL, opt_exit_injection_thread},
        {"unixsocketmon-max-size-print", required_argument, NULL, opt_unixsocketmon_max_size},
        {"rebootmon-abort-on-power-off", no_argument, NULL, opt_rebootmon_abort_on_power_off},
        {NULL, 0, NULL, 0}
    };
    const char* opts = "r:d:i:I:e:m:t:D:o:vx:a:f:V:spT:S:q:Mc:nblgj:k:w:W:hFC";

    int long_index = 0;
    while ((c = getopt_long (argc, argv, opts, long_opts, &long_index)) != -1)
        switch (c)
        {
            case 'r':
                json_kernel_path = optarg;
                break;
            case 'd':
                domain = optarg;
                break;
            case 'i':
                injection_pid = atoi(optarg);
                break;
            case 'I':
                injection_thread = atoi(optarg);
                break;
            case 'e':
                injection_cmd = optarg;
                break;
            case 'c':
                injection_cwd = optarg;
                break;
            case opt_exit_injection_thread:
                exit_injection_thread = true;
                break;
            case 'g':
                injection_global_search = true;
                break;
            case 'j':
                injection_timeout = atoi(optarg);
                break;
            case opt_terminate:
                terminate = true;
                break;
            case 'C':
                context_based_interception = true;
                break;
            case opt_context_interception_processes:
                context_processes = g_slist_prepend(context_processes, optarg);
                break;
            case opt_termination_timeout:
                termination_timeout = atoi(optarg);
                break;
            case 'm':
                if (!strncmp(optarg, "shellexec", 9))
                    injection_method = INJECT_METHOD_SHELLEXEC;
                if (!strncmp(optarg, "createproc", 10))
                    injection_method = INJECT_METHOD_CREATEPROC;
                if (!strncmp(optarg, "shellcode", 9))
                    injection_method = INJECT_METHOD_SHELLCODE;
                if (!strncmp(optarg, "execproc", 8))
                    injection_method = INJECT_METHOD_EXECPROC;
                break;
            case opt_write_file:
                if (optind >= argc || *argv[optind] == '-')
                {
                    fprintf(stderr, "--write-file <dst> parameter is missing!\n");
                    return drakvuf_exit_code_t::FAIL;
                }

                if (!std::filesystem::exists(optarg))
                {
                    fprintf(stderr, "--write-file <src> file (%s) not found!\n", optarg);
                    return drakvuf_exit_code_t::FAIL;
                }

                write_files[optarg] = argv[optind++];
                break;
            case opt_write_file_timeout:
                write_file_timeout = atoi(optarg);
                break;
            case 'V':
                shellexec_verb = optarg;
                break;
            case 't':
                timeout = atoi(optarg);
                break;
            case 'D':
                options.dump_folder = optarg;
                break;
            case 'o':
                if (!strncmp(optarg, "csv", 3))
                    output = OUTPUT_CSV;
                if (!strncmp(optarg, "kv", 2))
                    output = OUTPUT_KV;
                if (!strncmp(optarg, "json", 4))
                    output = OUTPUT_JSON;
                break;
            case 'x':
                if (!disable_plugin(optarg, plugin_list))
                {
                    fprintf(stderr, "Unknown plugin: %s\n", optarg);
                    return drakvuf_exit_code_t::FAIL;
                }
                break;
            case opt_wait_stop_plugins:
                wait_stop_plugins = true;
                wait_stop_plugins_timeout = atoi(optarg);
                break;
            case 'a':
                if (!enable_plugin(optarg, plugin_list, &disabled_all))
                {
                    fprintf(stderr, "Unknown plugin: %s\n", optarg);
                    return drakvuf_exit_code_t::FAIL;
                }
                break;
            case 'f':
                args.push_back(optarg);
                break;
            case 's':
                options.cpuid_stealth = true;
                break;
            case 'p':
                leave_paused = true;
                break;
            case 'T':
                options.tcpip_profile = optarg;
                break;
            case 'W':
                options.win32k_profile = optarg;
                break;
#ifdef DRAKVUF_DEBUG
            case 'v':
                verbose = true;
                break;
#endif
#ifdef ENABLE_PLUGIN_SYSCALLS
            case 'S':
                options.syscalls_filter_file = optarg;
                break;
            case opt_disable_sysret:
                options.disable_sysret = true;
                break;
#endif
#ifdef ENABLE_PLUGIN_PROCMON
            case 'q':
                if (!std::filesystem::exists(optarg))
                {
                    fprintf(stderr, "file %s does not exist!\n", optarg);
                    return drakvuf_exit_code_t::FAIL;
                }
                options.procmon_filter_file = optarg;
                break;
#endif
#ifdef ENABLE_PLUGIN_FILEDELETE
            case 'M':
                options.dump_modified_files = true;
                break;
            case 'n':
                options.filedelete_use_injector = true;
                break;
#endif
#ifdef ENABLE_PLUGIN_FILEEXTRACTOR
            case opt_fileextractor_timeout:
                options.fileextractor_timeout = strtoul(optarg, NULL, 0);
                break;
            case opt_fileextractor_hash:
                options.fileextractor_hash = strtoul(optarg, NULL, 0);
                break;
            case opt_fileextractor_extract:
                options.fileextractor_extract = strtoul(optarg, NULL, 0);
                break;
            case opt_fileextractor_exclude_list:
                if (!std::filesystem::exists(optarg))
                {
                    fprintf(stderr, "file %s does not exist!\n", optarg);
                    return drakvuf_exit_code_t::FAIL;
                }
                options.fileextractor_exclude_file = optarg;
                break;
#endif
#ifdef ENABLE_PLUGIN_BSODMON
            case 'b':
                options.abort_on_bsod = true;
                break;
            case opt_bsodmon_ignore_stop:
                bsodmon_ignore_stop = true;
                break;
            case opt_crashdump_dir:
                options.crashdump_dir = optarg;
                break;
#endif
            case 'l':
                libvmi_conf = true;
                break;
            case 'F':
                fast_singlestep = true;
                break;
            case opt_traps_ttl:
                limited_traps_ttl = strtoull(optarg, NULL, 0);
                break;
            case 'k':
                kpgd = strtoull(optarg, NULL, 0);
                break;
            case 'w':
                json_wow_path = optarg;
                break;
            case opt_json_sspicli:
                options.sspicli_profile = optarg;
                break;
            case opt_json_kernel32:
                options.kernel32_profile = optarg;
                break;
            case opt_json_kernelbase:
                options.kernelbase_profile = optarg;
                break;
            case opt_json_wow_kernel32:
                options.wow_kernel32_profile = optarg;
                break;
            case opt_json_ntdll:
                options.ntdll_profile = optarg;
                break;
            case opt_json_iphlpapi:
                options.iphlpapi_profile = optarg;
                break;
            case opt_json_mpr:
                options.mpr_profile = optarg;
                break;
            case opt_userhook_no_addr:
                options.userhook_no_addr = true;
                break;
            case opt_userhook_injection_mode:
                options.userhook_injection_mode = true;
                break;
            case opt_userhook_target_process:
                options.userhook_target_processes.push_back(optarg);
                break;
            case opt_ignore_pid:
            {
                auto pid = strtoull(optarg, NULL, 0);
                ignored_processes.insert(pid);
                break;
            }
#if defined(ENABLE_PLUGIN_WMIMON) || defined(ENABLE_PLUGIN_LINKMON) || defined(ENABLE_PLUGIN_FILETRACER)
            case opt_json_ole32:
                options.ole32_profile = optarg;
                break;
#endif
#ifdef ENABLE_PLUGIN_WMIMON
            case opt_json_wow_ole32:
                options.wow_ole32_profile = optarg;
                break;
            case opt_json_combase:
                options.combase_profile = optarg;
                break;
#endif
#ifdef ENABLE_PLUGIN_MEMDUMP
            case opt_memdump_dir:
                options.memdump_dir = optarg;
                break;
            case opt_dll_hooks_list:
                options.dll_hooks_list = optarg;
                break;
            case opt_json_clr:
                options.clr_profile = optarg;
                break;
            case opt_json_clr_64:
                options.clr_profile_64 = optarg;
                break;
            case opt_json_mscorwks:
                options.mscorwks_profile = optarg;
                break;
            case opt_memdump_disable_free_vm:
                options.memdump_disable_free_vm = true;
                break;
            case opt_memdump_disable_protect_vm:
                options.memdump_disable_protect_vm = true;
                break;
            case opt_memdump_disable_write_vm:
                options.memdump_disable_write_vm = true;
                break;
            case opt_memdump_disable_terminate_proc:
                options.memdump_disable_terminate_proc = true;
                break;
            case opt_memdump_disable_create_thread:
                options.memdump_disable_create_thread = true;
                break;
            case opt_memdump_disable_set_thread:
                options.memdump_disable_set_thread = true;
                break;
            case opt_memdump_disable_shellcode_detect:
                options.memdump_disable_shellcode_detect = true;
                break;
#endif
#if defined(ENABLE_PLUGIN_PROCDUMP) || defined(ENABLE_PLUGIN_PROCDUMP2)
            case opt_procdump_timeout:
                options.procdump_timeout = strtoul(optarg, NULL, 0);
                break;
            case opt_procdump_dir:
                options.procdump_dir = optarg;
                break;
            case opt_compress_procdumps:
                options.procdump_compression_method = DUMP_COMPRESSION_GZIP;
                break;
            case opt_json_hal:
                options.hal_profile = optarg;
                break;
#endif
#ifdef ENABLE_PLUGIN_PROCDUMP2
            case opt_procdump_disable_dump_on_finish:
                procdump_on_finish = false;
                break;
            case opt_procdump_new_processes_on_finish:
                options.procdump_new_processes_on_finish = true;
                break;
            case opt_procdump_disable_kideliverapc_hook:
                options.procdump_disable_kideliverapc_hook = true;
                break;
            case opt_procdump_disable_kedelayexecutionthread_hook:
                options.procdump_disable_kedelayexecutionthread_hook = true;
                break;
            case opt_procdump_use_maple_tree:
                options.procdump_use_maple_tree = true;
                break;
            case opt_procdump_exclude_list:
                if (!std::filesystem::exists(optarg))
                {
                    fprintf(stderr, "file %s does not exist!\n", optarg);
                }
                options.procdump_exclude_file = optarg;
                break;
            case opt_procdump_compression_method:
                if (!strncmp(optarg, "gzip", 4))
                    options.procdump_compression_method = DUMP_COMPRESSION_GZIP;
                else if (!strncmp(optarg, "zstd", 4))
                    options.procdump_compression_method = DUMP_COMPRESSION_ZSTD;
                else if (!strncmp(optarg, "none", 4))
                    options.procdump_compression_method = DUMP_COMPRESSION_NONE;
                break;
#endif
#ifdef ENABLE_PLUGIN_CODEMON
            case opt_codemon_dump_dir:
                options.codemon_dump_dir = optarg;
                break;
            case opt_codemon_filter_executable:
                options.codemon_filter_executable = optarg;
                break;
            case opt_codemon_log_everything:
                options.codemon_log_everything = true;
                break;
            case opt_codemon_dump_vad:
                options.codemon_dump_vad = true;
                break;
            case opt_codemon_analyse_system_dll_vad:
                options.codemon_analyse_system_dll_vad = true;
                break;
            case opt_codemon_default_benign:
                options.codemon_default_benign = true;
                break;
#endif
#ifdef ENABLE_PLUGIN_IPT
            case opt_ipt_dir:
                options.ipt_dir = optarg;
                break;
            case opt_ipt_trace_os:
                options.ipt_trace_os = true;
                break;
            case opt_ipt_trace_user:
                options.ipt_trace_user = true;
                break;
#endif
#ifdef ENABLE_PLUGIN_EXPLOITMON
            case opt_exploitmon_kernel2user_detect:
                options.exploitmon_kernel2user_detect = true;
                break;
#endif
#ifdef ENABLE_PLUGIN_OBJMON
            case opt_objmon_disable_create_hook:
                options.objmon_disable_create_hook = true;
                break;
            case opt_objmon_disable_duplicate_hook:
                options.objmon_disable_duplicate_hook = true;
                break;
#endif
#ifdef ENABLE_PLUGIN_HIDSIM
            case opt_hidsim_template:
                options.hidsim_template = optarg;
                break;
            case opt_hidsim_monitor_gui:
                options.hidsim_monitor_gui = true;
                break;
            case opt_hidsim_random_clicks:
                options.hidsim_random_clicks = true;
                break;
#endif
#ifdef ENABLE_PLUGIN_ROOTKITMON
            case opt_rootkitmon_json_fwpkclnt:
                options.fwpkclnt_profile = optarg;
                break;
            case opt_rootkitmon_json_fltmgr:
                options.fltmgr_profile = optarg;
                break;
            case opt_rootkitmon_json_ci:
                options.ci_profile = optarg;
                break;
#endif
#ifdef ENABLE_PLUGIN_CALLBACKMON
            case opt_callbackmon_json_netio:
                options.netio_profile = optarg;
                break;
            case opt_callbackmon_json_ndis:
                options.ndis_profile = optarg;
                break;
#endif
#ifdef ENABLE_PLUGIN_DKOMMON
            case opt_dkommon_json_services:
                options.services_profile = optarg;
                break;
#endif
#ifdef ENABLE_PLUGIN_UNIXSOCKETMON
            case opt_unixsocketmon_max_size:
                options.unixsocketmon_max_size = strtoull(optarg, NULL, 0);
                break;
#endif
#ifdef ENABLE_PLUGIN_REBOOTMON
            case opt_rebootmon_abort_on_power_off:
                options.rebootmon_abort_on_power_off = true;
                break;
#endif
            case 'h':
                print_usage();
                return drakvuf_exit_code_t::SUCCESS;
            case opt_libdrakvuf_not_get_userid:
                libdrakvuf_get_userid = false;
                break;
            case opt_enable_active_callback_check:
                enable_active_callback_check = true;
                break;
            case opt_lazy_disarm:
                lazy_disarm_hits = strtoul(optarg, NULL, 0);
                break;
            case opt_qmp_socket:
                qmp_socket = optarg;
                break;
            default:
                if (isalnum(c))
                    fprintf(stderr, "Unrecognized option: %c\n", c);
                else
                    fprintf(stderr, "Unrecognized option: %s\n", long_opts[long_index].name);
                return drakvuf_exit_code_t::FAIL;
        }

    if (!domain)
    {
        fprintf(stderr, "No domain name specified (-d)!\n");
        return drakvuf_exit_code_t::FAIL;
    }

    if (!json_kernel_path)
    {
        fprintf(stderr, "No kernel JSON profile specified (-r)!\n");
        return drakvuf_exit_code_t::FAIL;
    }

#ifndef HAVE_ZSTD
    if (options.procdump_compression_method == DUMP_COMPRESSION_ZSTD)
    {
        fprintf(stderr, "Drakvuf is compiled without ZSTD compression support!\n");
        return drakvuf_exit_code_t::FAIL;
    }
#endif

    /* for a clean exit */
    struct sigaction act;
    act.sa_handler = close_handler;
    act.sa_flags = 0;
    sigemptyset(&act.sa_mask);
    sigaction(SIGHUP, &act, nullptr);
    sigaction(SIGTERM, &act, nullptr);
    sigaction(SIGINT, &act, nullptr);

    struct sigaction act_timer;
    act_timer.sa_handler = timeout_handler;
    act_timer.sa_flags = 0;
    sigemptyset(&act_timer.sa_mask);
    sigaction(SIGALRM, &act_timer, nullptr);

    PRINT_DEBUG("Starting DRAKVUF initialization\n");

    try
    {
        drakvuf = std::make_unique<drakvuf_c>(
                domain,
                json_kernel_path,
                json_wow_path,
                output,
                leave_paused,
                libvmi_conf,
                kpgd,
                fast_singlestep,
                limited_traps_ttl,
                ignored_processes,
                libdrakvuf_get_userid,
                enable_active_callback_check
            );
        drakvuf->connect_qmp(qmp_socket);
    }
    catch (const std::exception& e)
    {
        fprintf(stderr, "Failed to initialize DRAKVUF: %s\n", e.what());
        return drakvuf_exit_code_t::FAIL;
    }

    PRINT_DEBUG("DRAKVUF initializated\n");

    drakvuf->set_lazy_disarm(lazy_disarm_hits);

    // The plugins start before the files are written and the sample is injected, so that they see the sample
    // from its first instruction. The injector owns its hijacked thread meanwhile (an exclusive injection):
    // plugins observe it, but cannot change its registers or inject into it.
    PRINT_DEBUG("Starting plugins\n");
    if (drakvuf->start_plugins(plugin_list, &options) < 0)
        return drakvuf_exit_code_t::FAIL;

    for (const auto&[src, dst] : write_files)
    {
        PRINT_DEBUG("Writing file ('%s' -> '%s') into running VM\n", src.c_str(), dst.c_str());
        injector_status_t ret = drakvuf->write_file(injection_pid, injection_thread, src.c_str(), dst.c_str(), write_file_timeout, injection_global_search);
        switch (ret)
        {
            case INJECTOR_SUCCEEDED:
                break;
            case INJECTOR_TIMEOUTED:
                fprintf(stderr, "Writefile timeout exceeds! (%s)!\n", src.c_str());
                return stop_plugins_and_exit(plugin_list, drakvuf_exit_code_t::WRITE_FILE_TIMEOUT);
            default:
                fprintf(stderr, "Failed to copy file (%s) into VM!\n", src.c_str());
                return stop_plugins_and_exit(plugin_list, drakvuf_exit_code_t::WRITE_FILE_ERROR);
        }

        if (is_interrupted)
            return stop_plugins_and_exit(plugin_list, drakvuf_exit_code_t::SUCCESS);
        clear_interrupt();
    }

    vmi_pid_t injected_pid = 0;
    if (injection_cmd)
    {
        PRINT_DEBUG("Starting injection with PID %i(%i) for %s\n", injection_pid, injection_thread, injection_cmd);
        injector_status_t ret = drakvuf->inject_cmd(
                injection_pid,
                injection_thread,
                injection_cmd,
                injection_cwd,
                injection_method,
                binary_path,
                target_process,
                injection_timeout,
                injection_global_search,
                args.size(),
                args.data(),
                shellexec_verb,
                &injected_pid
            );
        ret = check_injection_loop_end(ret);
        switch (ret)
        {
            case INJECTOR_FAILED_WITH_ERROR_CODE:
                return stop_plugins_and_exit(plugin_list, drakvuf_exit_code_t::INJECTION_UNSUCCESSFUL);
            case INJECTOR_FAILED:
                return stop_plugins_and_exit(plugin_list, drakvuf_exit_code_t::INJECTION_ERROR);
            case INJECTOR_SUCCEEDED:
                break;
            case INJECTOR_TIMEOUTED:
                return stop_plugins_and_exit(plugin_list, drakvuf_exit_code_t::INJECTION_TIMEOUT);
        }

        exit_injection_thread_if_requested(exit_injection_thread, injection_pid, injection_thread, injection_timeout);

        if (is_interrupted)
            return stop_plugins_and_exit(plugin_list, drakvuf_exit_code_t::SUCCESS);
        clear_interrupt();
    }
    if (procdump_on_finish)
        *options.procdump_on_finish = injected_pid;

    PRINT_DEBUG("Enabling context based interception.\n");

    if (context_based_interception)
        drakvuf->toggle_context_interception(context_processes);

    PRINT_DEBUG("Beginning DRAKVUF main loop\n");

    /* Start the event listener */
    drakvuf->loop(timeout);

    PRINT_DEBUG("Finished DRAKVUF main loop\n");

    switch (drakvuf->is_interrupted())
    {
        case SIGDRAKVUFKERNELPANIC:
            return drakvuf_exit_code_t::KERNEL_PANIC;
        case SIGDRAKVUFPOWEROFF:
            PRINT_DEBUG("Exit on power off\n");
            return drakvuf_exit_code_t::POWER_OFF;
        case SIGTERM:
            return drakvuf_exit_code_t::SUCCESS;
        default:
            clear_interrupt();
            break;
    }

    if (terminate && injected_pid)
        drakvuf->terminate(injection_pid, injection_thread, injected_pid, termination_timeout, terminated_processes);

    PRINT_DEBUG("Beginning stop plugins\n");

#ifdef ENABLE_PLUGIN_BSODMON
    if (bsodmon_ignore_stop)
        plugin_list[PLUGIN_BSODMON] = false;
#endif

    int rc = drakvuf->stop_plugins(plugin_list);
    if (rc < 0)
        return drakvuf_exit_code_t::FAIL;
    else if (rc == 0)
        return drakvuf_exit_code_t::SUCCESS;

    if (wait_stop_plugins)
        drakvuf->plugin_stop_loop(wait_stop_plugins_timeout, plugin_list);

    PRINT_DEBUG("Finished stop plugins\n");

    if (SIGDRAKVUFTIMEOUT == drakvuf->is_interrupted())
        return drakvuf_exit_code_t::PLUGINS_STOP_TIMEOUT;
    else
        return drakvuf_exit_code_t::SUCCESS;
}

int main(int argc, char** argv)
{
    try
    {
        return run(argc, argv);
    }
    catch (const std::exception& e)
    {
        fprintf(stderr, "Fatal error: %s\n", e.what());
        return 1;
    }
}

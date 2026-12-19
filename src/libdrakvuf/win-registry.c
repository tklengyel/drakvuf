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

#include <libvmi/libvmi.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/mman.h>
#include <stdio.h>
#include <glib.h>

#include "private.h"
#include "win.h"
#include "win-offsets.h"

//
// CM_KEY_NODE Flags
//
#define KEY_IS_VOLATILE                 0x0001
#define KEY_HIVE_EXIT                   0x0002
#define KEY_HIVE_ENTRY                  0x0004
#define KEY_NO_DELETE                   0x0008
#define KEY_SYM_LINK                    0x0010
#define KEY_COMP_NAME                   0x0020
#define KEY_PREDEF_HANDLE               0x0040
#define KEY_VIRT_MIRRORED               0x0080
#define KEY_VIRT_TARGET                 0x0100
#define KEY_VIRTUAL_STORE               0x0200


static char* win_reg_keycontrolblock_path( drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t p_key_control_block )
{
    status_t vmi_status ;
    addr_t p_name_control_block = 0 ;
    vmi_instance_t vmi = drakvuf->vmi;
    ACCESS_CONTEXT(ctx,
        .addr = p_key_control_block + drakvuf->offsets[ CM_KEY_NAMEBLOCK ],
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3
    );

    vmi_status = vmi_read_addr(vmi, &ctx, &p_name_control_block);

    if ( ( vmi_status == VMI_SUCCESS ) && p_name_control_block )
    {
        uint16_t name_length = 0 ;

        ctx.addr = p_name_control_block + drakvuf->offsets[ CM_KEY_NAMELENGTH ] ;

        if ( vmi_read_16( vmi, &ctx, &name_length ) == VMI_SUCCESS )
        {
            if ( name_length && ( name_length < 240 ) )
            {
                char* buf_ret = (char*)g_try_malloc0( name_length + 1 );

                if ( buf_ret )
                {
                    ctx.addr = p_name_control_block + drakvuf->offsets[ CM_KEY_NAMEBUFFER] ;

                    if ( VMI_SUCCESS == vmi_read( vmi, &ctx, name_length, buf_ret, NULL ) )
                    {
                        int i ;

                        for ( i=0 ; i< name_length ; i++ )
                        {
                            if ( ( buf_ret[ i ] < 32 ) || ( buf_ret[ i ] > 126 ) )
                                buf_ret[ i ] = '?' ;
                        }

                        buf_ret[ name_length ] = 0 ;

                        return buf_ret ;
                    }

                    g_free( buf_ret );
                }
            }
#ifdef DRAKVUF_DEBUG
            else
                PRINT_DEBUG( "Inconsistent registry key name length [%d]!!\n", name_length );
#endif
        }
    }

    return NULL ;
}


static gchar* win_reg_keybody_path( drakvuf_t drakvuf, drakvuf_trap_info_t* info, addr_t p_key_body )
{
    gchar* buf_ret = NULL ;
    status_t vmi_status ;
    vmi_instance_t vmi = drakvuf->vmi;
    addr_t p_key_control_block = 0 ;
    ACCESS_CONTEXT(ctx,
        .addr = p_key_body + drakvuf->offsets[ CM_KEY_CONTROL_BLOCK ],
        .translate_mechanism = VMI_TM_PROCESS_DTB,
        .dtb = info->regs->cr3
    );

    vmi_status = vmi_read_addr( vmi, &ctx, &p_key_control_block );

    if ( ( vmi_status == VMI_SUCCESS ) && p_key_control_block )
    {
        GSList* key_path_list = NULL ;
        /* Limit parent chain walk to prevent infinite loops / unbounded allocations
         * on corrupted keys with cyclic ParentKcb pointers */
        const unsigned int max_parent_depth = 512;
        unsigned int depth = 0;

        while ( ( vmi_status == VMI_SUCCESS ) && p_key_control_block )
        {
            if ( ++depth > max_parent_depth )
                break;

            char* key_path = win_reg_keycontrolblock_path( drakvuf, info, p_key_control_block );
            if ( !key_path )
                break;

            /*
             * struct _CM_KEY_CONTROL_BLOCK
             * {
             * [...]
             *     ULONG KcbUserFlags:4;         //0xb0
             *     ULONG KcbVirtControlFlags:4;  //0xb0
             *     ULONG KcbDebug:8;             //0xb0
             *     ULONG Flags:16;               //0xb0
             * [...]
             * };
             */

            ctx.addr = p_key_control_block + drakvuf->offsets[ CM_KEY_FLAGS ] + 2 ;

            uint16_t flags;
            vmi_status = vmi_read_16(vmi, &ctx, &flags);
            if ( VMI_SUCCESS == vmi_status && !( flags & KEY_HIVE_EXIT ) )
            {
                key_path_list = g_slist_prepend( key_path_list, key_path );
            }
            else
                g_free(key_path);

            ctx.addr = p_key_control_block + drakvuf->offsets[ CM_KEY_PARENTKCB ] ;

            addr_t next_p_key_control_block = 0;
            vmi_status = vmi_read_addr( vmi, &ctx, &next_p_key_control_block );
            if ( next_p_key_control_block == p_key_control_block )
                break;

            p_key_control_block = next_p_key_control_block;
        }

        if ( key_path_list )
        {
            GSList* iterator;
            for ( iterator = key_path_list; iterator ; iterator = iterator->next )
            {
                gchar* new_buf_ret = g_strconcat( buf_ret ?: "", "\\", (gchar*)iterator->data, NULL );
                g_free( iterator->data );

                g_free(buf_ret);
                buf_ret = new_buf_ret;
            }
        }

        g_slist_free( key_path_list );
    }

    return buf_ret ;
}


gchar* win_reg_keyhandle_path( drakvuf_t drakvuf, drakvuf_trap_info_t* info, uint64_t key_handle )
{
    addr_t process = info->proc_data.base_addr;

    if ( !process ) return NULL;

    addr_t obj = drakvuf_get_obj_by_handle( drakvuf, process, key_handle );

    if ( obj )
    {
        // TODO: Check if object type is REG_KEY
        addr_t p_key_body = obj + drakvuf->offsets[OBJECT_HEADER_BODY];

        if ( p_key_body )
            return win_reg_keybody_path( drakvuf, info, p_key_body );
    }

    return NULL;
}

import idaapi
import ida_kernwin
import ida_hexrays
import ida_funcs
import ida_lines
import idc
import idautils

# ================== Chooser Class ==================
class CallChooser(ida_kernwin.Choose):
    def __init__(self, title, calls):
        self.calls = calls
        columns = [
            ["Caller Function", 30],
            ["Call EA", 12 | ida_kernwin.Choose.CHCOL_HEX],
            ["Pseudocode", 50]
        ]
        ida_kernwin.Choose.__init__(self, title, columns, flags=ida_kernwin.Choose.CH_MULTI)
        self.icon = 32
        self.items = self._make_items()

    def _make_items(self):
        result = []
        for caller_func_ea, call_ea, call_lines in self.calls:
            caller_name = idc.get_func_name(caller_func_ea) or f"sub_{caller_func_ea:X}"
            for line in call_lines:
                clean_line = ' '.join(line.split())
                result.append([caller_name, f"{call_ea:X}", clean_line])
        return result

    def OnGetSize(self):
        return len(self.items)

    def OnGetLine(self, n):
        return self.items[n]

    def OnSelectLine(self, n):
        if isinstance(n, list):
            for idx in n:
                ea = int(self.items[idx][1], 16)
                idaapi.jumpto(ea)
        else:
            ea = int(self.items[n][1], 16)
            idaapi.jumpto(ea)
        return (ida_kernwin.Choose.NOTHING_CHANGED, )

# ================== Core Functionality ==================
def get_calls_in_function(func_ea, target_ea):
    try:
        cfunc = ida_hexrays.decompile(func_ea)
    except Exception:
        return []
    if not cfunc:
        return []

    lines = []
    sv = cfunc.get_pseudocode()
    target_name = idc.get_func_name(target_ea)
    if not target_name:
        return []

    for line in sv:
        text = ida_lines.tag_remove(line.line)
        if text.strip().startswith(target_name):
            lines.append(text)
    return lines

def list_function_calls_pseudocode(func_ea):
    if func_ea == idc.BADADDR:
        ida_kernwin.msg("[!] Invalid address.\n")
        return []

    calls = []
    for xref in idautils.XrefsTo(func_ea, 0):
        caller_func = ida_funcs.get_func(xref.frm)
        if caller_func:
            call_lines = get_calls_in_function(caller_func.start_ea, func_ea)
            if call_lines:
                calls.append((caller_func.start_ea, xref.frm, call_lines))
    return calls

def show_calls_by_ea(func_ea, name=None):
    if not ida_hexrays.init_hexrays_plugin():
        ida_kernwin.msg("[!] Hex-Rays plugin not available.\n")
        return

    calls = list_function_calls_pseudocode(func_ea)
    if not calls:
        ida_kernwin.msg(f"[*] No calls found for {name or hex(func_ea)}.\n")
        return

    title = f"Call List: {name or hex(func_ea)}"
    chooser = CallChooser(title, calls)
    chooser.Show()

# ================== Right-click Menu Callback ==================
class ShowCallsHandler(idaapi.action_handler_t):
    def activate(self, ctx):
        func_ea = idc.get_func_attr(ctx.cur_ea, idc.FUNCATTR_START)
        if func_ea == idc.BADADDR:
            ida_kernwin.msg("[!] Cannot resolve function address.\n")
            return 1

        func_name = idc.get_func_name(func_ea)
        show_calls_by_ea(func_ea, func_name)
        return 1

    def update(self, ctx):
        return idaapi.AST_ENABLE_FOR_WIDGET

# ================== Plugin Class ==================
class CallViewerPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_UNL
    comment = "List all calls to a function and display pseudocode"
    help = "Right-click a function in any view to list its call sites"
    wanted_name = "Function Call Viewer"
    wanted_hotkey = "Alt-Shift-C"

    ACTION_NAME = "callViewer:showcalls"

    def init(self):
        action_desc = idaapi.action_desc_t(
            self.ACTION_NAME,
            "Show Call List",
            ShowCallsHandler(),
            None,
            "List call sites for selected function",
            0
        )
        idaapi.register_action(action_desc)

        # 右键菜单绑定到 IDA View / Pseudocode / Functions
        idaapi.attach_action_to_menu("IDA View/Context", self.ACTION_NAME, idaapi.SETMENU_APP)
        idaapi.attach_action_to_menu("Hex-Rays/Pseudocode/Context", self.ACTION_NAME, idaapi.SETMENU_APP)
        idaapi.attach_action_to_menu("Functions window/Context", self.ACTION_NAME, idaapi.SETMENU_APP)
        return idaapi.PLUGIN_OK

    def run(self, arg):
        user_input = ida_kernwin.ask_str("", 0, "Enter function name or address:")
        if not user_input:
            return
        func_ea = idc.BADADDR
        if user_input.startswith("0x"):
            try:
                func_ea = int(user_input, 16)
            except:
                ida_kernwin.msg("[!] Invalid address.\n")
                return
        else:
            func_ea = idc.get_name_ea_simple(user_input)
        if func_ea == idc.BADADDR:
            ida_kernwin.msg("[!] Cannot resolve function.\n")
            return
        show_calls_by_ea(func_ea, user_input)

    def term(self):
        idaapi.detach_action_from_menu("IDA View/Context", self.ACTION_NAME)
        idaapi.detach_action_from_menu("Hex-Rays/Pseudocode/Context", self.ACTION_NAME)
        idaapi.detach_action_from_menu("Functions window/Context", self.ACTION_NAME)
        idaapi.unregister_action(self.ACTION_NAME)

def PLUGIN_ENTRY():
    return CallViewerPlugin()

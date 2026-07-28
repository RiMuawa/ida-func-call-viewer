import idaapi
import ida_kernwin
import ida_hexrays
import ida_funcs
import ida_lines
import idc
import idautils
import csv
import datetime
import os
import re

ACTION_HOTKEY = "Alt-W"
EXPORT_HOTKEY = "Alt-S"
EXPORT_ACTION_NAME = "callViewer:export"
EXPORT_COMMAND_CAPTION = "Export Call List..."
ACTIVE_CALL_CHOOSER = None

def clean_display_line(line):
    return ' '.join((line or "").split())

def sanitize_filename_part(text):
    text = clean_display_line(text or "call_list")
    text = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", text)
    text = text.strip(" ._")
    return text or "call_list"

def normalize_selection(sel):
    if sel in (None, ida_kernwin.Choose.NO_SELECTION):
        return []
    if isinstance(sel, (list, tuple, set)):
        return [idx for idx in sel if isinstance(idx, int) and idx >= 0]
    if isinstance(sel, int) and sel >= 0:
        return [sel]
    return []

# ================== Chooser Class ==================
class CallChooser(ida_kernwin.Choose):
    def __init__(self, title, calls, target_name=None):
        self.calls = calls
        self.target_name = target_name or "function"
        self.last_selection = []
        columns = [
            ["Caller Function", 30],
            ["Call EA", 12 | ida_kernwin.Choose.CHCOL_HEX],
            ["Pseudocode", 50]
        ]
        ida_kernwin.Choose.__init__(self, title, columns, flags=ida_kernwin.Choose.CH_MULTI)
        self.icon = 32
        self.items = self._make_items()
        # 当 chooser 创建时，设置全局变量
        global ACTIVE_CALL_CHOOSER
        ACTIVE_CALL_CHOOSER = self
        
        # 为这个 chooser 注册快捷键
        self.register_actions()

    def register_actions(self):
        """为当前 chooser 注册导出操作"""
        # 检查操作是否已存在（IDA 9.0 使用 ida_kernwin.action_exists）
        try:
            if hasattr(ida_kernwin, 'action_exists'):
                if ida_kernwin.action_exists(EXPORT_ACTION_NAME):
                    return
            elif hasattr(idaapi, 'action_exists'):
                if idaapi.action_exists(EXPORT_ACTION_NAME):
                    return
        except:
            pass
        
        # 如果操作不存在，注册它
        try:
            export_action_desc = idaapi.action_desc_t(
                EXPORT_ACTION_NAME,
                EXPORT_COMMAND_CAPTION,
                ExportCallsHandler(),
                EXPORT_HOTKEY,
                "Export the current call list to CSV",
                0
            )
            idaapi.register_action(export_action_desc)
        except Exception as e:
            ida_kernwin.msg(f"[!] Failed to register export action: {e}\n")

    def _make_items(self):
        result = []
        for caller_func_ea, call_ea, call_lines in self.calls:
            caller_name = idc.get_func_name(caller_func_ea) or f"sub_{caller_func_ea:X}"
            for line in call_lines:
                clean_line = clean_display_line(line)
                result.append([caller_name, f"{call_ea:X}", clean_line])
        return result

    def OnGetSize(self):
        return len(self.items)

    def OnGetLine(self, n):
        return self.items[n]

    def OnSelectionChange(self, sel):
        global ACTIVE_CALL_CHOOSER
        ACTIVE_CALL_CHOOSER = self
        self.last_selection = normalize_selection(sel)

    def OnPopup(self, widget, popup_handle):
        global ACTIVE_CALL_CHOOSER
        ACTIVE_CALL_CHOOSER = self
        
        # 确保导出操作已注册
        self.register_actions()
        
        # 添加到右键菜单
        try:
            idaapi.attach_action_to_popup(widget, popup_handle, EXPORT_ACTION_NAME, None)
        except Exception as e:
            ida_kernwin.msg(f"[!] Failed to attach export action to popup: {e}\n")

    def OnSelectLine(self, n):
        global ACTIVE_CALL_CHOOSER
        ACTIVE_CALL_CHOOSER = self
        self.last_selection = normalize_selection(n)
        if isinstance(n, list):
            for idx in n:
                ea = int(self.items[idx][1], 16)
                idaapi.jumpto(ea)
        else:
            ea = int(self.items[n][1], 16)
            idaapi.jumpto(ea)
        return (ida_kernwin.Choose.NOTHING_CHANGED, )

    def OnClose(self):
        # 当 chooser 关闭时，清除全局变量
        global ACTIVE_CALL_CHOOSER
        if ACTIVE_CALL_CHOOSER == self:
            ACTIVE_CALL_CHOOSER = None
        return 1

    def get_export_rows(self):
        selected_rows = [
            self.items[idx]
            for idx in self.last_selection
            if 0 <= idx < len(self.items)
        ]
        return selected_rows if selected_rows else self.items

    def get_default_export_path(self):
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        target = sanitize_filename_part(self.target_name)
        return f"call_list_{target}_{timestamp}.csv"

    def export_items(self):
        rows = self.get_export_rows()
        if not rows:
            ida_kernwin.msg("[!] No rows to export.\n")
            return

        default_path = self.get_default_export_path()
        output_path = ida_kernwin.ask_file(
            True,
            default_path,
            "Export call list as CSV"
        )
        if not output_path:
            return

        if not output_path.lower().endswith(".csv"):
            output_path += ".csv"

        try:
            with open(output_path, "w", newline="", encoding="utf-8-sig") as output_file:
                writer = csv.writer(output_file)
                writer.writerow(["Caller Function", "Call EA", "Pseudocode"])
                writer.writerows(rows)
            ida_kernwin.msg(f"[*] Exported {len(rows)} rows to {os.path.abspath(output_path)}\n")
        except Exception as exc:
            ida_kernwin.warning(f"Failed to export call list:\n{exc}")

# ================== Core Functionality ==================
def normalize_func_name(name):
    return (name or "").lstrip("._").lower()

def func_names_match(name_a, name_b):
    return normalize_func_name(name_a) == normalize_func_name(name_b) and normalize_func_name(name_a) != ""

def unwrap_call_target(expr):
    visited = set()
    current = expr
    while current is not None:
        current_id = id(current)
        if current_id in visited:
            break
        visited.add(current_id)

        try:
            if current.op in (ida_hexrays.cot_cast, ida_hexrays.cot_ref, ida_hexrays.cot_ptr):
                current = current.x
                continue
        except Exception:
            break
        return current
    return current

def get_call_target_ea(call_expr):
    try:
        target = unwrap_call_target(call_expr.x)
        if target is not None and target.op == ida_hexrays.cot_obj:
            return target.obj_ea
    except Exception:
        pass
    return idc.BADADDR

def get_call_target_name(call_expr):
    target_ea = get_call_target_ea(call_expr)
    if target_ea != idc.BADADDR:
        return idc.get_func_name(target_ea) or idc.get_name(target_ea) or ""

    try:
        target = unwrap_call_target(call_expr.x)
        if target is not None and target.op == ida_hexrays.cot_helper:
            return target.helper or ""
    except Exception:
        pass
    return ""

def iter_call_exprs(cfunc):
    class CallExprCollector(ida_hexrays.ctree_visitor_t):
        def __init__(self):
            ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
            self.calls = []

        def visit_expr(self, expr):
            if expr.op == ida_hexrays.cot_call:
                self.calls.append(expr)
            return 0

    collector = CallExprCollector()
    collector.apply_to(cfunc.body, None)
    return collector.calls

def get_call_line_in_function(func_ea, target_ea, call_ea):
    try:
        cfunc = ida_hexrays.decompile(func_ea)
    except Exception:
        cfunc = None

    target_name = idc.get_func_name(target_ea)
    if cfunc and target_name:
        call_exprs = iter_call_exprs(cfunc)
        exact_ea_matches = []
        named_matches = []

        for expr in call_exprs:
            expr_ea = getattr(expr, "ea", idc.BADADDR)
            expr_target_ea = get_call_target_ea(expr)
            expr_target_name = get_call_target_name(expr)

            if expr_ea == call_ea:
                exact_ea_matches.append((expr, expr_target_ea, expr_target_name))
            if expr_target_ea == target_ea or func_names_match(expr_target_name, target_name):
                named_matches.append((expr, expr_ea))

        chosen = None
        for expr, expr_target_ea, expr_target_name in exact_ea_matches:
            if expr_target_ea == target_ea or func_names_match(expr_target_name, target_name):
                chosen = expr
                break
        if chosen is None and exact_ea_matches:
            chosen = exact_ea_matches[0][0]
        if chosen is None and named_matches:
            named_matches.sort(key=lambda item: (
                getattr(item[0], "ea", idc.BADADDR) == idc.BADADDR,
                abs(item[1] - call_ea) if item[1] != idc.BADADDR else 0x7fffffff,
            ))
            chosen = named_matches[0][0]

        if chosen is not None:
            line = ida_lines.tag_remove(chosen.print1(cfunc))
            if line and not line.rstrip().endswith(";"):
                line += ";"
            return [line]

    # Fallback: still return one line per xref instead of scanning the whole
    # caller function, otherwise multiple xrefs in the same caller duplicate
    # every matched pseudocode line.
    disasm_line = ida_lines.tag_remove(idc.generate_disasm_line(call_ea, 0)) or ""
    if not disasm_line:
        disasm_line = ida_lines.tag_remove(idc.GetDisasm(call_ea)) or ""
    return [disasm_line] if disasm_line else []

def list_function_calls_pseudocode(func_ea):
    if func_ea == idc.BADADDR:
        ida_kernwin.msg("[!] Invalid address.\n")
        return []

    calls = []
    seen_call_eas = set()
    for xref in idautils.XrefsTo(func_ea, 0):
        if xref.frm in seen_call_eas:
            continue
        seen_call_eas.add(xref.frm)

        caller_func = ida_funcs.get_func(xref.frm)
        if caller_func:
            call_lines = get_call_line_in_function(caller_func.start_ea, func_ea, xref.frm)
            if call_lines:
                calls.append((caller_func.start_ea, xref.frm, call_lines))
    return calls

def normalize_selected_text(text):
    text = ida_lines.tag_remove(text or "").strip()
    if not text:
        return ""

    # Pseudocode highlights may include a whole call expression. Keep the
    # callee part so "foo(a, b)" resolves as "foo".
    for separator in ("(", " ", "\t", "\n", "\r"):
        if separator in text:
            text = text.split(separator, 1)[0]

    return text.strip("&*()[]{};,")

def ea_to_callable_ea(ea):
    if ea in (None, idc.BADADDR):
        return idc.BADADDR

    func = ida_funcs.get_func(ea)
    if func:
        return func.start_ea

    # Imported/library functions often have a name and xrefs but no function
    # body in the database. Keep their named EA so XrefsTo() still works.
    if idc.get_name(ea) or idc.get_func_name(ea):
        return ea
    return idc.BADADDR

def resolve_function_text(text):
    text = normalize_selected_text(text)
    if not text:
        return (idc.BADADDR, None)

    candidates = [text]
    if "." in text:
        candidates.append(text.split(".")[-1])
    if "::" in text:
        candidates.append(text.split("::")[-1])

    seen = set()
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.add(candidate)

        ea = idc.get_name_ea_simple(candidate)
        callable_ea = ea_to_callable_ea(ea)
        if callable_ea != idc.BADADDR:
            return (callable_ea, idc.get_func_name(callable_ea) or idc.get_name(callable_ea) or candidate)

        try:
            ea = int(candidate, 0)
        except Exception:
            ea = idc.BADADDR
        callable_ea = ea_to_callable_ea(ea)
        if callable_ea != idc.BADADDR:
            return (callable_ea, idc.get_func_name(callable_ea) or idc.get_name(callable_ea) or hex(callable_ea))

    return (idc.BADADDR, None)

def get_highlighted_function():
    viewer = ida_kernwin.get_current_viewer()
    if not viewer:
        return (idc.BADADDR, None)

    highlighted = ida_kernwin.get_highlight(viewer)
    if not highlighted:
        return (idc.BADADDR, None)

    if isinstance(highlighted, tuple):
        highlighted = highlighted[0]
    return resolve_function_text(highlighted)

def get_operand_function(ea):
    if ea in (None, idc.BADADDR):
        return (idc.BADADDR, None)

    for operand_idx in range(8):
        operand_text = idc.print_operand(ea, operand_idx)
        if operand_text:
            func_ea, func_name = resolve_function_text(operand_text)
            if func_ea != idc.BADADDR:
                return (func_ea, func_name)

        operand_ea = idc.get_operand_value(ea, operand_idx)
        func_ea = ea_to_callable_ea(operand_ea)
        if func_ea != idc.BADADDR:
            return (func_ea, idc.get_func_name(func_ea) or idc.get_name(func_ea) or hex(func_ea))

    return (idc.BADADDR, None)

def get_current_function(ea):
    func_ea = ea_to_callable_ea(ea)
    if func_ea == idc.BADADDR:
        return (idc.BADADDR, None)
    return (func_ea, idc.get_func_name(func_ea) or idc.get_name(func_ea) or hex(func_ea))

def resolve_target_function(ctx=None):
    func_ea, func_name = get_highlighted_function()
    if func_ea != idc.BADADDR:
        return (func_ea, func_name)

    current_ea = getattr(ctx, "cur_ea", idc.BADADDR) if ctx is not None else ida_kernwin.get_screen_ea()
    func_ea, func_name = get_operand_function(current_ea)
    if func_ea != idc.BADADDR:
        return (func_ea, func_name)

    return get_current_function(current_ea)

def show_calls_by_ea(func_ea, name=None):
    global ACTIVE_CALL_CHOOSER

    if not ida_hexrays.init_hexrays_plugin():
        ida_kernwin.msg("[!] Hex-Rays plugin not available.\n")
        return

    calls = list_function_calls_pseudocode(func_ea)
    if not calls:
        ida_kernwin.msg(f"[*] No calls found for {name or hex(func_ea)}.\n")
        return

    title = f"Call List: {name or hex(func_ea)}"
    chooser = CallChooser(title, calls, name or hex(func_ea))
    ACTIVE_CALL_CHOOSER = chooser
    chooser.Show()

# ================== Right-click Menu Callback ==================
class ShowCallsHandler(idaapi.action_handler_t):
    def activate(self, ctx):
        func_ea, func_name = resolve_target_function(ctx)
        if func_ea == idc.BADADDR:
            ida_kernwin.msg("[!] Cannot resolve function address.\n")
            return 1

        show_calls_by_ea(func_ea, func_name)
        return 1

    def update(self, ctx):
        return idaapi.AST_ENABLE_FOR_WIDGET

class ExportCallsHandler(idaapi.action_handler_t):
    def activate(self, ctx):
        if ACTIVE_CALL_CHOOSER is None:
            ida_kernwin.msg("[!] No active call list to export.\n")
            return 1

        ACTIVE_CALL_CHOOSER.export_items()
        return 1

    def update(self, ctx):
        # 只要存在 active chooser 就启用
        if ACTIVE_CALL_CHOOSER is not None:
            return idaapi.AST_ENABLE_FOR_WIDGET
        return idaapi.AST_DISABLE_FOR_WIDGET

# ================== Plugin Class ==================
class CallViewerPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_UNL
    comment = "List all calls to a function and display pseudocode"
    help = "Right-click a function in any view to list its call sites"
    wanted_name = "Function Call Viewer"
    wanted_hotkey = ACTION_HOTKEY

    ACTION_NAME = "callViewer:showcalls"

    def init(self):
        # 注册 Show Call List 操作
        action_desc = idaapi.action_desc_t(
            self.ACTION_NAME,
            "Show Call List",
            ShowCallsHandler(),
            ACTION_HOTKEY,
            "List call sites for selected function",
            0
        )
        idaapi.register_action(action_desc)

        # 注册 Export 操作（全局注册一次）
        export_action_desc = idaapi.action_desc_t(
            EXPORT_ACTION_NAME,
            EXPORT_COMMAND_CAPTION,
            ExportCallsHandler(),
            EXPORT_HOTKEY,
            "Export the current call list to CSV",
            0
        )
        idaapi.register_action(export_action_desc)

        # 右键菜单绑定到 IDA View / Pseudocode / Functions
        idaapi.attach_action_to_menu("IDA View/Context", self.ACTION_NAME, idaapi.SETMENU_APP)
        idaapi.attach_action_to_menu("Hex-Rays/Pseudocode/Context", self.ACTION_NAME, idaapi.SETMENU_APP)
        idaapi.attach_action_to_menu("Functions window/Context", self.ACTION_NAME, idaapi.SETMENU_APP)
        
        # 将导出功能添加到 Edit 菜单
        idaapi.attach_action_to_menu("Edit/", EXPORT_ACTION_NAME, idaapi.SETMENU_APP)
        
        return idaapi.PLUGIN_OK

    def run(self, arg):
        func_ea, func_name = resolve_target_function()
        if func_ea != idc.BADADDR:
            show_calls_by_ea(func_ea, func_name)
            return

        user_input = ida_kernwin.ask_str("", 0, "Enter function name or address:")
        if not user_input:
            return
        func_ea, func_name = resolve_function_text(user_input)
        if func_ea == idc.BADADDR:
            ida_kernwin.msg("[!] Cannot resolve function.\n")
            return
        show_calls_by_ea(func_ea, func_name or user_input)

    def term(self):
        idaapi.detach_action_from_menu("IDA View/Context", self.ACTION_NAME)
        idaapi.detach_action_from_menu("Hex-Rays/Pseudocode/Context", self.ACTION_NAME)
        idaapi.detach_action_from_menu("Functions window/Context", self.ACTION_NAME)
        idaapi.detach_action_from_menu("Edit/", EXPORT_ACTION_NAME)
        idaapi.unregister_action(self.ACTION_NAME)
        idaapi.unregister_action(EXPORT_ACTION_NAME)

def PLUGIN_ENTRY():
    return CallViewerPlugin()
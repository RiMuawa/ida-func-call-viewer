# IDA-FUNC-CALL-VIEWER

A lightweight IDA Pro plugin for listing function calls and displaying their pseudocode in a clean and readable format. Extra tabs, spaces, and formatting artifacts are automatically removed to improve clarity.

## Features

- List all call sites for a selected function.
- Display one pseudocode or disassembly line per call site.
- Avoid duplicated call lines when one caller contains multiple calls to the same target.
- Double-click a result row to jump to the corresponding call site in IDA.
- Press the hotkey or right-click a highlighted function name in Pseudocode / IDA View to list calls to that selected function.
- Export the visible call list to CSV from the result window.

## Use Case

This plugin is especially useful when:

- You want to quickly analyze all calls to a specific function.
- You need a cleaner xref-style view with pseudocode output for easier code review or analysis.

## Getting Started

1. Download `IDA-FUNC-CALL-VIEWER.py` or clone this repository.
2. Copy the script to your IDA `plugins` directory.
3. Restart IDA Pro.
4. Open the call list by pressing **Alt+W**, using `Edit -> Plugins -> Function Call Viewer`, or right-clicking a function name and choosing **Show Call List**.

## Usage

- In Pseudocode or IDA View, place the cursor on a function name or highlight it, then press **Alt+W**.
- You can also right-click the selected function name and choose **Show Call List**.
- If no function name can be resolved from the current selection or operand, the plugin falls back to the current function.
- If needed, run the plugin from `Edit -> Plugins -> Function Call Viewer` and enter a function name or address manually.

## Export

After the call list window opens:

- Press **Alt+S** in the call list window, or right-click the list and choose **Export Call List...**.
- If one or more rows are selected, only selected rows are exported.
- If no rows are selected, the full table is exported.
- The exported CSV columns are `Caller Function`, `Call EA`, and `Pseudocode`.
- The default filename is `call_list_<function>_<timestamp>.csv`.

## Configuration

No additional configuration is required. You can enter a function name, such as `system`, or an address, such as `0x401000`, when prompted.

## IDA Version Notice

This plugin is compatible with:

- IDA 7.x and later.
- Hex-Rays Decompiler plugin is required for pseudocode output.
- If Hex-Rays cannot extract a call expression, the plugin falls back to the disassembly line at the call site.

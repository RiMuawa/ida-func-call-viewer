# IDA-FUNC-CALL-VIEWER

A lightweight IDA Pro plugin for listing function calls and displaying their pseudocode in a clean and readable format. Extra tabs, spaces, and formatting artifacts are automatically removed to improve clarity.

## Features

- List all call sites for a selected function.
- Display pseudocode of calls with unnecessary formatting removed.
- Double-click to jump to the corresponding call site in IDA.

## Use Case

This plugin is especially useful when:

- You want to quickly analyze all calls to a specific function.
- You need better xref view with pseudocode output for easier code review or analysis.

## Getting Started

1. Download the `IDA-FUNC-CALL-VIEWER.py` file or clone the repository.
2. Copy the script to your IDA `plugins` directory.
3. **Restart IDA Pro**.
4. Open the call list dialog by pressing **Alt+Shift+C** or u can find it at `Edit -> Plugins -> Function Call Viewer`

## Configuration

No additional configuration is required. You can enter a function name (e.g., `system`) or address (e.g., `0x401000`) when prompted, and the plugin will display all calls with cleaned pseudocode.

## IDA Version Notice

This plugin is compatible with:

- IDA 7.x and later (requires Hex-Rays Decompiler plugin).
- Tested on IDA Pro with Python 3 support.

## TODO

- [ ] Add right-click menu functionality:
    - Show a menu in Functions window ,ida view window and pseudocode window with options like “Show Call List”.
    - Ensure proper integration with hotkeys and context menu activation.

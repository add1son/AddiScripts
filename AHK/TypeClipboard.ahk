#Requires AutoHotkey v2.0
#SingleInstance Force

; ---------------------------------------------------------------
; Ctrl+Shift+V: type the clipboard as keystrokes.
; Works into VirtualBox VMs / AnyDesk sessions, including when an
; elevated window (UAC prompt, admin console) is focused remotely.
; ---------------------------------------------------------------

; --- 1. Run elevated --------------------------------------------
; A non-admin AHK can't see hotkeys or send input while an elevated
; window has focus (UIPI). Prefer launching via Task Scheduler with
; "Run with highest privileges"; this is the fallback.
if !A_IsAdmin {
    try Run('*RunAs "' A_AhkPath '" /restart "' A_ScriptFullPath '"')
    ExitApp
}

; --- 2. Keep our keyboard hook on top ---------------------------
; VirtualBox and AnyDesk install their own low-level keyboard hooks
; when they grab focus/capture. The newest hook sees keys first, so
; theirs can swallow Ctrl+Shift+V before AHK does. Re-install ours
; every time one of those windows becomes active.
GroupAdd "RemoteTargets", "ahk_exe VirtualBoxVM.exe"
GroupAdd "RemoteTargets", "ahk_exe VirtualBox.exe"
GroupAdd "RemoteTargets", "ahk_exe AnyDesk.exe"

InstallKeybdHook(true, true)
SetTimer WatchFocus, 250

WatchFocus() {
    static lastHwnd := 0
    hwnd := WinExist("A")
    if (hwnd = lastHwnd)
        return
    lastHwnd := hwnd
    if WinActive("ahk_group RemoteTargets")
        InstallKeybdHook(true, true)   ; force re-install so we're first in the chain
}

; --- 3. Hotkey ---------------------------------------------------
; $ forces the hook (instead of RegisterHotKey, which remote/VM
; keyboard capture bypasses).
$^+v:: TypeClipboard()

TypeClipboard() {
    text := A_Clipboard
    if (text = "")
        return

    ; Wait for you to let go of Ctrl/Shift. Otherwise the guest sees
    ; them still held and gets Ctrl+Shift+<char> instead of text.
    KeyWait "Ctrl", "T3"
    KeyWait "Shift", "T3"

    ; CRLF would send Enter twice in Raw mode.
    text := StrReplace(text, "`r`n", "`n")

    ; SendEvent with delays: SendInput bursts get dropped by VMs and
    ; remote sessions. {Raw} (not {Text}) so normal characters go out
    ; as real scancodes; Unicode packets don't translate into a guest.
    SetKeyDelay 15, 15
    SendEvent "{Raw}" text
}
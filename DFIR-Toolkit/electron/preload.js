/**
 * DFIR Toolkit - Electron Preload Script
 * Exposes safe APIs to the renderer process via contextBridge.
 */
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("dfir", {
  // Backend URL
  getBackendUrl: () => ipcRenderer.invoke("get-backend-url"),
  getAppVersion: () => ipcRenderer.invoke("get-app-version"),

  // Window controls
  minimize: () => ipcRenderer.invoke("window-minimize"),
  maximize: () => ipcRenderer.invoke("window-maximize"),
  close:    () => ipcRenderer.invoke("window-close"),

  // File system dialogs
  openFolder:    (path)    => ipcRenderer.invoke("open-folder", path),
  openDialog:    (options) => ipcRenderer.invoke("show-open-dialog", options),
  saveDialog:    (options) => ipcRenderer.invoke("show-save-dialog", options),
});

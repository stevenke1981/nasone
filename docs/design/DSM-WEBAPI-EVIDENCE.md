# DSM 功能與公開 Web API 佐證

以 DSM 7.4 的功能分類對照 NASone 的首批範圍與路線圖。API 名稱、方法及版本採原廠公開文件所載的範例或參考章節。每一列的實機狀態獨立記錄。調查範圍以原廠開發者頁面與使用者文件為準。 [DSM 7.4 技術規格][dsm] · [Synology 開發者文件索引][dev]

## 有公開 Web API 文件的對照

| NASone 對照 | 原廠公開 API | 文件版本與證據 | DSM 7.4 實機 |
|---|---|---|---|
| 日後的 API 探索 | `SYNO.API.Info` · `query` | v1。DSM Login Web API 指南的 DSM 7.0 範例使用 `entry.cgi`，File Station 指南較早的範例使用 `query.cgi`。 [登入與探索][login] · [File Station API][files] | `NOT_RUN` |
| 日後的 DSM 工作階段 | `SYNO.API.Auth` · `login`、`logout` | DSM Login Web API 指南列 v3–v7，操作範例用 v6。File Station 指南另有 v3 範例。 [登入與探索][login] · [File Station API][files] | `NOT_RUN` |
| `share.list` | `SYNO.FileStation.List` · `list_share` | File Station 參考章節列 v2，DSM Login 指南的 DSM 7.0 範例用 v1。NASone 首批讀取 mock metadata。 [登入與探索][login] · [File Station API][files] | `NOT_RUN` |
| File Station 服務資訊 | `SYNO.FileStation.Info` · `get` | v2。回傳 File Station 的資訊與能力。NASone 首批 `system.info` 回報本機 backend 與狀態。 [File Station API][files] | `NOT_RUN` |
| `file.ls` | `SYNO.FileStation.List` · `list` | v2 參考章節列目錄內容。 [File Station API][files] | `NOT_RUN` |
| `file.stat` | `SYNO.FileStation.List` · `getinfo` | File Station 指南在 v2 參考章節列出此方法，前面的範例使用 v1。 [File Station API][files] | `NOT_RUN` |
| `file.search` | `SYNO.FileStation.Search` · `start` | v2 參考章節。文件另列 `list`、`stop`、`clean` 處理搜尋工作。 [File Station API][files] | `NOT_RUN` |
| `file.mkdir` | `SYNO.FileStation.CreateFolder` · `create` | v2 範例。操作對象是共用資料夾內的目錄。 [File Station API][files] | `NOT_RUN` |
| 檔案改名 | `SYNO.FileStation.Rename` · `rename` | v2 範例。 [File Station API][files] | `NOT_RUN` |
| `file.cp`、`file.mv` | `SYNO.FileStation.CopyMove` · `start`、`status` | v3 範例。文件另列 `stop`，其範例使用 v1。 [File Station API][files] | `NOT_RUN` |
| `file.rm` | `SYNO.FileStation.Delete` · `start`、`status`、`stop` | v2 非同步範例。文件另有 v1 的 `delete` 同步範例。 [File Station API][files] | `NOT_RUN` |
| `file.du` | `SYNO.FileStation.DirSize` · `start`、`status`、`stop` | v2 範例。大小計算以工作進度查詢。 [File Station API][files] | `NOT_RUN` |
| `file.checksum` 的 MD5 對照 | `SYNO.FileStation.MD5` · `start`、`status`、`stop` | v2 範例。這組方法只涵蓋 MD5。 [File Station API][files] | `NOT_RUN` |

## 功能可確認，API 契約待查

| DSM 功能 | NASone 對照 | 已核對的功能資料 | 公開 API 名稱、方法與版本 | DSM 7.4 實機 |
|---|---|---|---|---|
| 硬碟、SMART、儲存集區及儲存空間 | `storage.disk`、`storage.smart`、`storage.pool`、`storage.volume` | [儲存空間管理員][storage] | 待查 `SYNO.Storage.CGI.*`、`SYNO.Core.Storage.*` | `NOT_RUN` |
| 建立與設定共用資料夾、指定權限 | `share.create`、`share.update`、`share.delete`、`share.permission` | [DSM 技術規格][dsm] · [共用資料夾預設權限][share] | 待查 `SYNO.Core.Share*`。File Station 的 `CreateFolder/create` 佐證的是共用資料夾內的目錄。 | `NOT_RUN` |
| 本機帳號、群組與 ACL | `user`、`group`、`acl` | [DSM 帳號、身分與權限][dsm] · [共用資料夾預設權限][share] | 待查 `SYNO.Core.User*`、`SYNO.Core.Group*`、`SYNO.Core.ACL` | `NOT_RUN` |
| 本機快照與跨系統複寫 | `snapshot`、`replication` | [Snapshot Replication 規格][snapshot] | 待查 `SYNO.Core.Share.Snapshot`、`SYNO.DR.Plan*` | `NOT_RUN` |
| 備份任務、目的地、版本及還原 | `backup.task`、`backup.repo`、`backup.version` | [Hyper Backup 規格][backup] | 待查 `SYNO.Backup.*` | `NOT_RUN` |
| 套件與排程 | `package`、`schedule` | [DSM 功能與系統操作][dsm] · [DSM 套件開發指南][dev] | 待查 `SYNO.Core.Package*`、`SYNO.Core.TaskScheduler`、`SYNO.Core.EventScheduler` | `NOT_RUN` |
| 網路介面與檔案服務 | `network`、`service.smb`、`service.nfs`、`service.ssh` | [DSM 技術規格][dsm] · [DSM 7.4 檔案存取手冊][access] | 待查 `SYNO.Core.Network*`、`SYNO.Core.FileServ.*`、`SYNO.Core.Terminal` | `NOT_RUN` |
| 系統、日誌、資源監控、安全顧問及通知 | `system`、`log`、`monitor`、`security`、`notify` | [DSM 系統操作、監控與安全][dsm] | 待查 `SYNO.DSM.Info`、`SYNO.Core.System*`、`SYNO.Core.SyslogClient.*`、`SYNO.Core.SecurityScan.*`、`SYNO.Core.Notification.*` | `NOT_RUN` |

## 後續驗證資料

待有經授權的測試機，再記錄機型、DSM 完整版本、套件版本、測試帳號角色、`SYNO.API.Info` 提供的路徑與版本範圍，以及操作結果。實機證據取得後才可用於相容層的路由決策。 [DSM Login Web API 指南][login]

[dsm]: https://www.synology.com/zh-tw/dsm/7.4/software_spec
[dev]: https://www.synology.com/en-us/support/developer
[login]: https://global.download.synology.com/download/Document/Software/DeveloperGuide/Os/DSM/All/enu/DSM_Login_Web_API_Guide_enu.pdf
[files]: https://global.download.synology.com/download/Document/Software/DeveloperGuide/Package/FileStation/All/enu/Synology_File_Station_API_Guide.pdf
[storage]: https://kb.synology.com/zh-tw/DSM/help/DSM/StorageManager/StorageManager_desc?version=7
[share]: https://kb.synology.com/zh-tw/DSM/tutorial/acl_default_permissions_for_share_folders
[snapshot]: https://www.synology.com/en-me/dsm/7.4/software_spec/snapshot_replication
[backup]: https://www.synology.com/zh-tw/dsm/7.4/software_spec/hyper_backup
[access]: https://kb.synology.com/zh-tw/UG/Syno_UsersGuide_NAServer_7_4/5

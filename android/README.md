# Dodo Plus Android

工程入口为此目录，使用 JDK 17 或 21、Android SDK Platform 36 和 Build Tools 35.0.0。将 `ANDROID_HOME` 指向 SDK，或在本目录的 `local.properties` 中指定 `sdk.dir`。

```sh
./gradlew testDebugUnitTest assembleDebug assembleRelease lintDebug --no-daemon
```

## APK 与签名

Gradle 的 `assembleDebug` 和 `assembleRelease` 共用 `app/src/main/jniLibs` 中已有的 Rust 库。修改 Rust 代码后，请在仓库根目录运行 `./scripts/build-android.sh --debug --apk` 或 `./scripts/build-android.sh --release --apk`，同步重建原生库、绑定和 APK。两种构建均支持隧道延迟探测。

- Debug 输出到 `app/build/outputs/apk/debug/app-debug.apk`。Release 输出到 `app/build/outputs/apk/release/app-release.apk`，启用 R8 优化、混淆和资源压缩。`app/proguard-rules.pro` 保留 JNA 与 UniFFI 的反射和回调接口。发布时请按版本归档 `app/build/outputs/mapping/release/mapping.txt`。
- 正式签名需要同时提供四个非空环境变量。将 `DODO_KEYSTORE_PATH` 设为现有密钥库的路径（推荐绝对路径），`DODO_KEYSTORE_PASSWORD` 设为库密码，`DODO_KEY_ALIAS` 设为签名别名，`DODO_KEY_PASSWORD` 设为私钥密码。请通过本地环境或 CI 的密钥管理功能提供这些值，避免提交密钥和密码。
- 任一变量为空或文件不存在时，Release 自动用本机 Debug 密钥签名，可直接安装到 Android 16+ 手机或鸿蒙卓易通试用。正式发布前请用 SDK Build Tools 的 `apksigner verify --print-certs app/build/outputs/apk/release/app-release.apk` 核对证书指纹。**Debug 密钥仅供试用**。同包名应用更换签名后无法直接覆盖安装，卸载会清除本地配置和凭据。

## GeoIP 自动注入

Gradle 优先打包手动放入 `app/src/main/assets/GeoLite2-Country.mmdb` 的文件。如果该文件不存在，构建会读取 `DODO_GEOIP_DB` 指定的文件，变量未设置或为空时使用 `~/.config/dodo-plus/GeoLite2-Country.mmdb`。`stageGeoIp` 将找到的数据库复制到 `app/build/generated/geoip/assets/`，以 `assets/GeoLite2-Country.mmdb` 打包到两个 APK。请确认所用数据库具备相应的再分发授权。

缺少数据库时仍可构建。首次启动时，应用仅在沙盒中没有数据库时原子安装内置版本，设置页可手动导入或更新。重置会清除手动导入的数据库。

## 绑定与运行

- 缺少 `app/src/main/java/app/dodoplus/ffi/dodo_mobile.kt` 时，Gradle 仅为此次构建加入 `app/src/stubFfi/java`。预览版可以查看界面、导入本地示例，无法建立真实 VPN。模拟连接仅供显式启用的单测使用。
- 真机版使用与 Rust 库同批生成的 Kotlin 绑定。生成时采用 `crates/dodo-mobile/uniffi.toml` 中的包名与错误字段映射。两个 ABI 的动态库分别放在 `app/src/main/jniLibs/arm64-v8a/libdodo_mobile.so` 和 `app/src/main/jniLibs/x86_64/libdodo_mobile.so`。重新运行 Gradle 后自动跳过 stub。只生成 Kotlin 文件足以验证编译，设备连接还需要对应的原生库。
- APK 内的库按未压缩方式打包。用 `zipalign -c -P 16 4 app/build/outputs/apk/debug/app-debug.apk` 校验 ZIP 对齐，并单独检查各 ELF 的 LOAD 段（已使用支持 16 KiB 页对齐的 JNA 5.17.0 AAR）。

## 系统接口与数据

`DodoApplication` 持有进程唯一的 Repository。Compose、磁贴、通知与 Always-on 共用连接状态。系统授权由 Activity 处理，服务负责前台通知与网络回调。Android 的 `protect(Int)` 返回布尔值，UniFFI 同名方法返回 Unit，因此由服务内的适配器检查结果，失败时向 Rust 抛出 `MobileException.Tun`。TUN fd 在 `detachFd()` 后由 Rust 独占。

Rust 根据真实承载前缀选择 TUN 网段。Android 复核地址冲突、保留虚拟 DNS 与 Fake-IP 路由。连接或 Holding 期间修改分应用名单时，若 TUN 仍活跃，桥接层直接调用 `reestablishTun()`，并检查平台成功建立 TUN 的计数是否递增。调用失败或未建立新 TUN 时回滚内存与磁盘中的名单。真机版需重新生成包含此方法的 UniFFI 绑定。

沙盒位于 `noBackupFilesDir/dodo-plus/`。每份配置以 UUID 标识，`profiles/*.dodo.yaml` 是加密容器，包含 YAML 原文、凭据与规则覆盖。AES-GCM 使用 Android Keystore 提供的 256 位密钥、随机 IV 和绑定 UUID 的附加认证数据。导入时以名称识别更新，仅当新旧配置均非开发模式且 `remote`、`transport.tls_tcp_remote`、`sni`、`tls.mode`、`tls.ca` 与 `tls.ca_pem` 一致时保留已存凭据。单独修改规则或备注可保留密码。遇到开发模式、身份变化或无法确认身份时清除旧凭据。新配置中非空的 `auth.username` 和 `auth.password` 分别优先使用。日志页只读取核心事件的时间与类别，诊断正文由 Rust 脱敏。

## DNS 与兼容性

「设置 → DNS 与兼容性」作用于所有节点。默认返回真实 IP。开启「Fake-IP 加速」后，客户端与服务端协商成功时，会为确定走隧道的域名分配临时地址。开启「卓易通兼容模式」后，即使系统未识别出卓易通，也会使用真实 IP，并为直连域名添加国内备用 DNS。关闭兼容模式后恢复此前的 Fake-IP 选择。偏好保存在应用沙盒的 `dns-preferences.json` 中，重置全部数据时一并清除。

「QUIC 可靠 UDP」独立于上面两项，默认关闭，旧版偏好缺少该字段时也默认为关闭。开启后，下次连接 QUIC 时，隧道内的 UDP 报文会改走可靠 IP 帧，停用 H3 DATAGRAM。此设置不影响直连 UDP 或 TCP 兼容模式。在相同网络和分流模式下，用同一页面对照测试，观察故障是否与数据报丢弃有关。可靠传输可能增加等待时间。

已连接但网页打不开时，先在「诊断」导出脱敏诊断包，再在「网络工具箱」点「刷新 DNS 与分流缓存」，重试同一页面。此操作保留 VPN 连接和诊断记录，只刷新 Dodo 内部状态。系统和其他应用可能仍会使用各自的缓存。

## 设备验收

1. 从文件管理器、系统分享、SAF 和剪贴板导入，验证同名覆盖提示、凭据失效和权限拒绝路径。
2. 连接 QUIC 与 TLS/TCP，检查前台通知、分流模式、切换直连时系统 VPN 钥匙消失，以及恢复规则时重建 TUN。
3. 保持连接修改应用名单并核查诊断中的生效包名，切换 Wi-Fi 与蜂窝网络，检查 Holding、严格私人 DNS 告警及断网恢复。
4. 验证撤销 VPN 权限、通知断开、磁贴和 Always-on。卓易通下分别核对宿主与容器内应用的实际出口，宿主不提供磁贴时允许静默降级。
5. 开启 Fake-IP，再打开卓易通兼容模式，确认加速开关暂停。重启应用后兼容模式保持，关闭兼容模式后加速恢复。在线刷新 DNS 与分流缓存，核对连接时长及协议未重置。

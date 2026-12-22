# Dodo Plus Android

工程入口为此目录，使用 JDK 17 或 21、Android SDK Platform 36 和 Build Tools 35.0.0。将 `ANDROID_HOME` 指向 SDK，或在本目录的 `local.properties` 中指定 `sdk.dir`。

```sh
./gradlew assembleDebug testDebugUnitTest lintDebug
```

## 绑定与运行

- 缺少 `app/src/main/java/app/dodoplus/ffi/dodo_mobile.kt` 时，Gradle 仅为此次构建加入 `app/src/stubFfi/java`。预览版可以查看界面、导入本地示例，无法建立真实 VPN。模拟连接仅供显式启用的单测使用。
- 真机版使用与 Rust 库同批生成的 Kotlin 绑定。生成时采用 `crates/dodo-mobile/uniffi.toml` 中的包名与错误字段映射。两个 ABI 的动态库分别放在 `app/src/main/jniLibs/arm64-v8a/libdodo_mobile.so` 和 `app/src/main/jniLibs/x86_64/libdodo_mobile.so`。重新运行 Gradle 后自动跳过 stub。只生成 Kotlin 文件足以验证编译，设备连接还需要对应的原生库。
- 可将有再分发授权的国家库置于 `app/src/main/assets/GeoLite2-Country.mmdb`。首次启动原子安装，缺少资源时可通过设置页导入。重置会清除手动导入的数据库。
- APK 内的库按未压缩方式打包。用 `zipalign -c -P 16 4 app/build/outputs/apk/debug/app-debug.apk` 校验 ZIP 对齐，并单独检查各 ELF 的 LOAD 段（已使用支持 16 KiB 页对齐的 JNA 5.17.0 AAR）。

## 系统接口与数据

`DodoApplication` 持有进程唯一的 Repository。Compose、磁贴、通知与 Always-on 共用连接状态。系统授权由 Activity 处理，服务负责前台通知与网络回调。Android 的 `protect(Int)` 返回布尔值，UniFFI 同名方法返回 Unit，因此由服务内的适配器检查结果，失败时向 Rust 抛出 `MobileException.Tun`。TUN fd 在 `detachFd()` 后由 Rust 独占。

Rust 根据真实承载前缀选择 TUN 网段。Android 复核地址冲突、保留虚拟 DNS 与 Fake-IP 路由。当前 v1 接口没有强制重建 TUN 的方法。仅更改应用名单时，若相同规则被核心去重，桥接层会在此次刷新中临时附加分配器忽略的默认前缀，让 Rust 重新执行原子换管，然后恢复真实网络快照。桥接层检查建立回调计数，失败会回滚名单。核心提供显式刷新接口后可移除此兼容逻辑。

沙盒位于 `noBackupFilesDir/dodo-plus/`。每份配置以 UUID 标识，`profiles/*.dodo.yaml` 是加密容器，包含 YAML 原文、凭据与规则覆盖。AES-GCM 使用 Android Keystore 提供的 256 位密钥、随机 IV 和绑定 UUID 的附加认证数据。导入时以名称识别更新，相同原文保留凭据，任何原文变化均清空另存的密码。日志页只读取核心事件的时间与类别，诊断正文由 Rust 脱敏。

## 设备验收

1. 从文件管理器、系统分享、SAF 和剪贴板导入，验证同名覆盖提示、凭据失效和权限拒绝路径。
2. 连接 QUIC 与 TLS/TCP，检查前台通知、分流模式、切换直连时系统 VPN 钥匙消失，以及恢复规则时重建 TUN。
3. 保持连接修改应用名单并核查诊断中的生效包名，切换 Wi-Fi 与蜂窝网络，检查 Holding、严格私人 DNS 告警及断网恢复。
4. 验证撤销 VPN 权限、通知断开、磁贴和 Always-on。卓易通仅接管容器内 Android 应用，宿主不提供磁贴时允许静默降级。

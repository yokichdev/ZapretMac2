import AppKit
import CryptoKit
import Foundation
import Security

@_silgen_name("AuthorizationExecuteWithPrivileges")
private func executeWithPrivileges(
    _ authorization: AuthorizationRef,
    _ path: UnsafePointer<CChar>,
    _ flags: AuthorizationFlags,
    _ arguments: UnsafeMutablePointer<UnsafeMutablePointer<CChar>>,
    _ pipe: UnsafeMutablePointer<UnsafeMutablePointer<FILE>?>
) -> OSStatus

struct Strategy {
    let id: String
    let name: String
}

@main
struct ZapretPortMain {
    static func main() {
        if CommandLine.arguments.count > 1 {
            do {
                guard let r = Bundle.main.resourceURL else { throw PortIssue("Нет ресурсов приложения") }
                try PortCore.run(Array(CommandLine.arguments.dropFirst()),payload:r.appendingPathComponent("Payload"))
            } catch { FileHandle.standardError.write(Data((error.localizedDescription+"\n").utf8)); exit(2) }
            return
        }
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        app.run()
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let fileManager = FileManager.default
    private let menu = NSMenu()
    private var statusItem: NSStatusItem!
    private var startStopItem = NSMenuItem()
    private var testItem = NSMenuItem()
    private var versionItem = NSMenuItem()
    private var strategyItems: [NSMenuItem] = []
    private var ipsetItems: [NSMenuItem] = []
    private var strategies: [Strategy] = []
    private var timer: Timer?
    private var busy = false
    private var testing = false
    private var cancellingTest = false
    private var authorization: AuthorizationRef?
    private var instanceLock: Int32 = -1


    private var dataRoot: URL {
        fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("ZapretPort", isDirectory: true)
    }

    private var payloadURL: URL {
        Bundle.main.resourceURL!.appendingPathComponent("Payload", isDirectory: true)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        do {
            try lockApplication()
            try initializeUserData()
            strategies = try PortCore.catalog(payloadURL)
        } catch {
            NSApp.activate(ignoringOtherApps:true)
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.messageText = "ZapretPort"
            alert.informativeText = error.localizedDescription
            alert.runModal()
            NSApp.terminate(nil)
            return
        }
        buildMenu()
        refreshMenu()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            self?.refreshMenu()
        }

    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        refreshMenu()
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if busy || testing {
            showInformation("Дождись завершения текущей операции или останови тест.")
            return .terminateCancel
        }
        return .terminateNow
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let authorization {
            AuthorizationFree(authorization, [.destroyRights])
        }
        if instanceLock >= 0 { close(instanceLock); instanceLock = -1 }
    }

    private func lockApplication() throws {
        try fileManager.createDirectory(at:dataRoot,withIntermediateDirectories:true)
        let path = dataRoot.appendingPathComponent(".ui.lock").path
        let fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else { throw PortIssue("Не удалось создать файл блокировки интерфейса") }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            close(fd); throw PortIssue("Другой экземпляр ZapretPort уже открыт")
        }
        instanceLock = fd
    }

    private func initializeUserData() throws {
        let lists = dataRoot.appendingPathComponent("lists", isDirectory: true)
        try fileManager.createDirectory(at: lists, withIntermediateDirectories: true)
        let defaults = payloadURL.appendingPathComponent("default-lists", isDirectory: true)
        for name in try fileManager.contentsOfDirectory(atPath: defaults.path) {
            let target = lists.appendingPathComponent(name)
            if !fileManager.fileExists(atPath: target.path) {
                try fileManager.copyItem(at: defaults.appendingPathComponent(name), to: target)
            }
        }
        let strategyFile = dataRoot.appendingPathComponent("selected-strategy")
        if !fileManager.fileExists(atPath: strategyFile.path) {
            try writeState("general-simple-fake", to: strategyFile)
        }
        let ipsetFile = dataRoot.appendingPathComponent("ipset-mode")
        if !fileManager.fileExists(atPath: ipsetFile.path) {
            try writeState("none", to: ipsetFile)
        }
    }

    private func buildMenu() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem.menu = menu
        menu.delegate = self
        menu.autoenablesItems = false

        startStopItem = NSMenuItem(title: "Запустить", action: #selector(toggleService), keyEquivalent: "")
        startStopItem.target = self
        menu.addItem(startStopItem)

        let strategyRoot = NSMenuItem(title: "Выбор стратегии", action: nil, keyEquivalent: "")
        let strategyMenu = NSMenu()
        strategyMenu.autoenablesItems = false
        for strategy in strategies {
            let item = NSMenuItem(title: strategy.name, action: #selector(selectStrategy(_:)), keyEquivalent: "")
            item.target = self
            item.representedObject = strategy.id
            strategyMenu.addItem(item)
            strategyItems.append(item)
        }
        strategyRoot.submenu = strategyMenu
        menu.addItem(strategyRoot)

        let ipsetRoot = NSMenuItem(title: "Переключить IPSet", action: nil, keyEquivalent: "")
        let ipsetMenu = NSMenu()
        ipsetMenu.autoenablesItems = false
        for mode in ["none", "loaded", "any"] {
            let item = NSMenuItem(title: mode, action: #selector(selectIPSet(_:)), keyEquivalent: "")
            item.target = self
            item.representedObject = mode
            ipsetMenu.addItem(item)
            ipsetItems.append(item)
        }
        ipsetRoot.submenu = ipsetMenu
        menu.addItem(ipsetRoot)

        menu.addItem(.separator())
        testItem = NSMenuItem(title: "Тест стратегий", action: #selector(testStrategies), keyEquivalent: "")
        testItem.target = self
        menu.addItem(testItem)
        let openLists = NSMenuItem(title: "Открыть списки", action: #selector(openLists), keyEquivalent: "")
        openLists.target = self
        menu.addItem(openLists)
        for (label, action) in [("Импорт списка из файла…", #selector(importList)), ("Совместимость с Windows…", #selector(showCatalog)), ("Проверить сборку", #selector(inspectBuild)), ("Удалить службу…", #selector(uninstallService))] {
            let item = NSMenuItem(title: label,action:action,keyEquivalent:"")
            item.target = self; menu.addItem(item)
        }
        menu.addItem(.separator())
        versionItem = NSMenuItem(title: versionTitle, action: nil, keyEquivalent: "")
        versionItem.target = self
        menu.addItem(versionItem)
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Выход", action: #selector(quitApp), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)
    }

    private func refreshMenu() {
        guard statusItem != nil else { return }
        let state = serviceState()
        let running = state.loaded
        startStopItem.title = running ? (state.interfaceReady ? "Остановить" : "Остановить (не готово)") : "Запустить"
        statusItem.button?.image = statusIcon(running: state.interfaceReady)
        statusItem.button?.toolTip = running ? (state.interfaceReady ? "Служба и интерфейс ZapretPort активны; доступность сети отдельно не проверена" : "Служба загружена, но интерфейс ZapretPort не готов") : "Служба ZapretPort остановлена"
        let selectedStrategy = readState(from: dataRoot.appendingPathComponent("selected-strategy"))
        for item in strategyItems {
            item.state = item.representedObject as? String == selectedStrategy ? .on : .off
            item.isEnabled = !busy
        }
        let selectedIPSet = readState(from: dataRoot.appendingPathComponent("ipset-mode"))
        for item in ipsetItems {
            item.state = item.representedObject as? String == selectedIPSet ? .on : .off
            item.isEnabled = !busy
        }
        startStopItem.isEnabled = !busy
        if testing {
            let progress = readState(from: dataRoot.appendingPathComponent("strategy-test-progress"))
            if cancellingTest {
                testItem.title = "Остановка теста…"
            } else {
                testItem.title = progress.isEmpty ? "Остановить" : "Остановить — \(progress)"
            }
        } else {
            testItem.title = "Тест стратегий"
        }
        testItem.isEnabled = testing ? !cancellingTest : !busy
        versionItem.title = versionTitle
        versionItem.isEnabled = false
    }

    private func statusIcon(running: Bool) -> NSImage {
        let image = NSImage(size: NSSize(width: 18, height: 18))
        image.lockFocus()
        NSColor.black.setStroke()
        let z = NSBezierPath()
        z.lineWidth = 2
        z.lineCapStyle = .round
        z.lineJoinStyle = .round
        z.move(to: NSPoint(x: 4, y: 14))
        z.line(to: NSPoint(x: 14, y: 14))
        z.line(to: NSPoint(x: 4, y: 4))
        z.line(to: NSPoint(x: 14, y: 4))
        z.stroke()
        if !running {
            let slash = NSBezierPath()
            slash.lineWidth = 2.4
            slash.lineCapStyle = .round
            slash.move(to: NSPoint(x: 3, y: 15))
            slash.line(to: NSPoint(x: 15, y: 3))
            slash.stroke()
        }
        image.unlockFocus()
        image.isTemplate = true
        return image
    }

    private func serviceState() -> (loaded: Bool, interfaceReady: Bool) {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = ["print", "system/local.yokich.zapretport"]
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            let output = String(decoding:pipe.fileHandleForReading.readDataToEndOfFile(),as:UTF8.self)
            process.waitUntilExit()
            let loaded = process.terminationStatus == 0
            let active = output.split(whereSeparator: \.isNewline).first(where: {
                $0.trimmingCharacters(in:.whitespaces).hasPrefix("state = ")
            })?.trimmingCharacters(in:.whitespaces) == "state = running"
            return (loaded, loaded && active && if_nametoindex("utun50") != 0)
        } catch { return (false,false) }
    }
    private func isRunning() -> Bool { serviceState().loaded }

    private func readState(from url: URL) -> String {
        guard let value = try? String(contentsOf: url, encoding: .utf8) else { return "" }
        return value.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func writeState(_ value: String, to url: URL) throws {
        try (value + "\n").write(to: url, atomically: true, encoding: .utf8)
    }

    @objc private func toggleService() {
        guard !busy && !testing else { return }
        if isRunning() {
            runPrivileged(script: "stop.sh", arguments: [])
        } else {
            runPrivileged(script: "install.sh", arguments: [dataRoot.path])
        }
    }

    @objc private func selectStrategy(_ sender: NSMenuItem) {
        guard !busy && !testing, let id = sender.representedObject as? String else { return }
        applySetting(id, file:"selected-strategy")
    }
    @objc private func selectIPSet(_ sender: NSMenuItem) {
        guard !busy && !testing, let mode = sender.representedObject as? String else { return }
        applySetting(mode, file:"ipset-mode")
    }
    private func applySetting(_ value: String, file: String) {
        let url = dataRoot.appendingPathComponent(file)
        let previous = readState(from:url)
        do {
            try writeState(value,to:url)
            refreshMenu()
            if isRunning() {
                runPrivileged(script:"restart.sh",arguments:[]) { [weak self] failure in
                    guard let self, failure != nil else { return }
                    // Restore the configuration (and do not silently claim the running service
                    // has recovered; the restart script verifies and stops on failure).
                    do { try self.writeState(previous,to:url); self.refreshMenu() }
                    catch { self.showError("Не удалось восстановить настройку: "+error.localizedDescription) }
                }
            }
        } catch { showError(error.localizedDescription) }
    }

    @objc private func uninstallService() {
        guard !busy && !testing else { return }
        let a = NSAlert(); a.alertStyle = .warning; a.messageText="Удалить службу ZapretPort?"
        a.informativeText = "Служба остановится; её системные файлы и журналы будут удалены. Приложение и твои списки останутся."
        a.addButton(withTitle:"Отмена"); a.addButton(withTitle:"Удалить")
        if a.runModal() == .alertSecondButtonReturn { runPrivileged(script:"uninstall.sh", arguments:[]) }
    }
    @objc private func inspectBuild() {
        do { showInformation(try PortCore.inspect(payloadURL)) } catch { showError(error.localizedDescription) }
    }
    @objc private func importList() {
        guard !busy && !testing else { return }
        let panel = NSOpenPanel(); panel.allowsMultipleSelection = false; panel.canChooseDirectories = false
        panel.message = "Выбери текстовый список доменов или IP/CIDR. Другие файлы не изменятся."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let alert = NSAlert(); alert.messageText = "Какой список заменить?"
        let choice = NSPopUpButton(frame:NSRect(x:0,y:0,width:270,height:26))
        choice.addItems(withTitles:PortCore.lists)
        if PortCore.lists.contains(url.lastPathComponent) { choice.selectItem(withTitle:url.lastPathComponent) }
        alert.accessoryView=choice; alert.informativeText = "Проверка пройдёт до записи. Для активной службы изменения вступят в силу после перезапуска."
        alert.addButton(withTitle:"Отмена"); alert.addButton(withTitle:"Заменить")
        guard alert.runModal() == .alertSecondButtonReturn, let name = choice.titleOfSelectedItem else { return }
        do {
            let text = try PortCore.normalizeList(url,name:name)
            let target = dataRoot.appendingPathComponent("lists").appendingPathComponent(name)
            if let old = try? Data(contentsOf:target) { try old.write(to:target.appendingPathExtension("previous"), options:.atomic) }
            try text.write(to:target,atomically:true,encoding:.utf8)
            showInformation("Сохранён "+name+": "+String(text.split(separator:"\n").count)+" записей.")
        } catch { showError(error.localizedDescription) }
    }
    @objc private func showCatalog() {
        let u = payloadURL.appendingPathComponent("windows-audit.json")
        do {
            let rows = try JSONDecoder().decode([WindowsRecord].self,from:Data(contentsOf:u))
            let missing = rows.filter { $0.nativePreset == nil }.map { $0.name }.joined(separator:", ")
            showInformation("Нативных профилей: "+String(strategies.count)+". BAT в Windows: "+String(rows.count)+".\nБез одноимённого Mac-профиля: "+missing+".\n\n"+PortCore.limitations)
        } catch { showError(error.localizedDescription) }
    }

    @objc private func openLists() {
        NSWorkspace.shared.open(dataRoot.appendingPathComponent("lists", isDirectory: true))
    }

    private var currentVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "—"
    }

    private var versionTitle: String {
        "Версия \(currentVersion)"
    }

    @objc private func testStrategies() {
        let report = dataRoot.appendingPathComponent("strategy-test.txt")
        let cancel = dataRoot.appendingPathComponent("strategy-test-cancel")
        if testing {
            do {
                try Data().write(to: cancel, options: .atomic)
                cancellingTest = true
                refreshMenu()
            } catch {
                showError(error.localizedDescription)
            }
            return
        }
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = "Тест стратегий"
        alert.informativeText = "Проверка будет выполняться в фоне, повторное нажатие остановит тест."
        alert.addButton(withTitle: "Запустить")
        alert.addButton(withTitle: "Отмена")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        try? fileManager.removeItem(at: report)
        try? fileManager.removeItem(at: cancel)
        testing = true
        cancellingTest = false
        runPrivileged(
            script: "test-strategies.sh",
            arguments: [dataRoot.path, String(getuid()), String(getgid())]
        ) { [weak self] failure in
            guard let self else { return }
            let wasCancelled = self.cancellingTest
            self.testing = false
            self.cancellingTest = false
            try? self.fileManager.removeItem(at: cancel)
            self.refreshMenu()
            guard failure == nil else { return }
            if wasCancelled {
                self.showInformation("Тест остановлен. Настройки восстановлены.")
                return
            }
            guard let text = try? String(contentsOf: report, encoding: .utf8) else {
                self.showError("Отчёт тестирования не найден")
                return
            }
            let best = text.split(whereSeparator: \.isNewline)
                .first { $0.hasPrefix("Лучшая:") }
                .map(String.init) ?? "Тест завершён"
            NSWorkspace.shared.open(report)
            self.showInformation(best)
        }
    }

    @objc private func quitApp() {
        NSApp.terminate(nil)
    }

    private func runPrivileged(script: String, arguments: [String], completion: ((String?) -> Void)? = nil) {
        if busy { return }
        busy = true
        refreshMenu()
        let payload = payloadURL
        let dataArguments = arguments
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            var failure: String?
            do {
                guard ["install.sh", "stop.sh", "restart.sh", "test-strategies.sh", "uninstall.sh"].contains(script) else { throw PortIssue("Неизвестная служебная операция") }
                // Root never executes a script from the user's writable bundle or temp tree.
                // Copy only allowlisted files first; hash the private copies before executing.
                let quote = self.shellQuote
                var lines = ["set -eu", "umask 077", "export PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                    "work=$(/usr/bin/mktemp -d /private/var/tmp/zapretport.XXXXXXXX)",
                    "trap '/bin/rm -rf \"$work\"' EXIT", "cd \"$work\""]
                let owner = getuid()
                guard owner >= 500 else { throw PortIssue("Приложение должно работать от обычного пользователя") }
                for (relative, digest, size) in TrustedPayload.files {
                    let source = payload.appendingPathComponent(relative)
                    let dest = "./" + relative
                    lines.append("/bin/mkdir -p "+quote((dest as NSString).deletingLastPathComponent))
                    // Source belongs to the interactive user. Never open it as root.
                    // Copy bounded bytes as the owner; validate exact length/hash in private stage.
                    let reader = "set -eu; [ -f \"$1\" ] && [ ! -L \"$1\" ] || exit 1; /usr/bin/head -c \"$2\" \"$1\""
                    lines.append("(cd / && /usr/bin/sudo -n -u "+quote("#"+String(owner))+" -H /bin/sh -c "+quote(reader)+" sh "+quote(source.path)+" "+String(size+1)+") > "+quote(dest))
                    lines.append("test \"$(/usr/bin/stat -f %z "+quote(dest)+")\" = "+String(size)+" || { echo 'Размер ресурса изменился'; exit 1; }")
                    lines.append("hash=$(/usr/bin/shasum -a 256 < "+quote(dest)+")")
                    lines.append("test \"${hash%% *}\" = "+quote(digest)+" || { echo 'Содержимое приложения изменилось'; exit 1; }")
                    lines.append("/bin/chmod "+((relative.hasSuffix(".sh") || relative == "bin/zport-engine") ? "755 " : "644 ")+quote(dest))
                }
                let needsPayload = script == "install.sh" || script == "test-strategies.sh"
                lines.append((["/bin/sh", quote("./"+script)] + (needsPayload ? ["\"$work\""] : []) + dataArguments.map(quote)).joined(separator:" "))
                let result = try self.executePrivileged(command:"(\n"+lines.joined(separator:"\n")+"\n) 2>&1")
                if result.status != 0 {
                    failure = result.output.isEmpty ? "Операция не выполнена" : result.output
                    let diagnostics = self.serviceDiagnostics()
                    if !diagnostics.isEmpty {
                        failure = (failure ?? "Операция не выполнена") + "\n\n" + diagnostics
                    }
                }
            } catch {
                failure = error.localizedDescription
            }
            DispatchQueue.main.async {
                self.busy = false
                self.refreshMenu()
                if let failure { self.showError(failure) }
                completion?(failure)
            }
        }
    }

    private func executePrivileged(command: String) throws -> (status: Int32, output: String) {
        var auth = authorization
        if auth == nil {
            let status = kAuthorizationRightExecute.withCString { name in
                var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
                return withUnsafeMutablePointer(to: &item) { item in
                    var rights = AuthorizationRights(count: 1, items: item)
                    return AuthorizationCreate(&rights, nil, [.interactionAllowed, .extendRights], &auth)
                }
            }
            guard status == errAuthorizationSuccess, let auth else {
                throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
            }
            authorization = auth
        }
        guard let auth else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(errAuthorizationInvalidRef)) }
        let arguments = calloc(3, MemoryLayout<UnsafeMutablePointer<CChar>>.stride)!
            .bindMemory(to: UnsafeMutablePointer<CChar>.self, capacity: 3)
        arguments[0] = strdup("-c")!
        let marker = "ZAPRET_EXIT_STATUS="
        let wrappedCommand = command + "\nresult=$?\nprintf '\\n" + marker + "%d\\n' \"$result\""
        arguments[1] = strdup(wrappedCommand)!
        defer {
            free(arguments[0])
            free(arguments[1])
            free(arguments)
        }
        var pipe: UnsafeMutablePointer<FILE>?
        let executeStatus = "/bin/sh".withCString {
            executeWithPrivileges(auth, $0, [], arguments, &pipe)
        }
        guard executeStatus == errAuthorizationSuccess, let pipe else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(executeStatus))
        }
        var output = Data()
        var buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = fread(&buffer, 1, buffer.count, pipe)
            if count == 0 { break }
            output.append(buffer, count: count)
        }
        fclose(pipe)
        var text = String(data: output, encoding: .utf8) ?? ""
        guard let range = text.range(of: marker, options: .backwards) else { return (1, text) }
        let statusText = text[range.upperBound...].prefix { $0.isNumber }
        let exitStatus = Int32(statusText) ?? 1
        text.removeSubrange(range.lowerBound...)
        return (exitStatus, text.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func serviceDiagnostics() -> String {
        let root = URL(fileURLWithPath: "/Library/Application Support/ZapretPort", isDirectory: true)
        for name in ["engine.log", "zapret.log"] {
            let url = root.appendingPathComponent(name)
            if let text = try? String(contentsOf: url, encoding: .utf8) {
                let lines = text.split(whereSeparator: \.isNewline).suffix(18)
                if !lines.isEmpty { return lines.joined(separator: "\n") }
            }
        }
        return ""
    }

    private func showError(_ message: String) {
        DispatchQueue.main.async {
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.alertStyle = .critical
            alert.messageText = "ZapretPort"
            alert.informativeText = message
            alert.runModal()
        }
    }

    private func showInformation(_ message: String) {
        DispatchQueue.main.async {
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.alertStyle = .informational
            alert.messageText = "ZapretPort"
            alert.informativeText = message
            alert.runModal()
        }
    }
}

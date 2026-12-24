import Foundation
import Darwin

/// User-owned state only. Runtime copies are read under this same UID by
/// the service. Refuse redirected or non-regular objects and bound reads.
struct PortStateStore {
    let root: URL
    private var lists: URL { root.appendingPathComponent("lists",isDirectory:true) }

    private static func checkDirectory(_ url: URL, create: Bool) throws {
        if create && mkdir(url.path,mode_t(0o700)) != 0 && errno != EEXIST {
            throw PortIssue("Не удалось создать каталог: "+url.lastPathComponent)
        }
        let fd=open(url.path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)
        guard fd>=0 else { throw PortIssue("Ожидается обычный каталог: "+url.lastPathComponent) }
        defer { close(fd) }
        var st=stat()
        guard fstat(fd,&st)==0, (st.st_mode&mode_t(S_IFMT))==mode_t(S_IFDIR), st.st_uid==getuid() else {
            throw PortIssue("Каталог не принадлежит текущему пользователю: "+url.lastPathComponent)
        }
        if (st.st_mode & 0o777) != 0o700 && fchmod(fd,0o700) != 0 { throw PortIssue("Не удалось ограничить доступ к каталогу: "+url.lastPathComponent) }
    }
    func prepare() throws {
        try Self.checkDirectory(root,create:true)
        try Self.checkDirectory(lists,create:true)
    }
    private func checkedURL(_ name:String, list:Bool) throws -> URL {
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\0") else {
            throw PortIssue("Некорректное имя файла")
        }
        try Self.checkDirectory(root,create:false)
        if list { try Self.checkDirectory(lists,create:false) }
        return (list ? lists : root).appendingPathComponent(name)
    }
    private func existsRegular(_ url:URL) throws -> Bool {
        var st=stat()
        if lstat(url.path,&st) != 0 {
            if errno==ENOENT { return false }
            throw PortIssue("Не удалось проверить файл: "+url.lastPathComponent)
        }
        guard (st.st_mode&mode_t(S_IFMT))==mode_t(S_IFREG), st.st_uid==getuid() else {
            throw PortIssue("Необычный или чужой файл: "+url.lastPathComponent)
        }
        return true
    }
    private func atomicWrite(_ bytes:Data, to url:URL) throws {
        _=try existsRegular(url)
        // The parent is owner-only. Atomic rename preserves the previous file
        // until the new contents are written; never open a link to overwrite it.
        try bytes.write(to:url,options:.atomic)
        let fd=open(url.path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK)
        guard fd>=0 else { throw PortIssue("Не удалось открыть сохранённый файл: "+url.lastPathComponent) }
        defer { close(fd) }
        var st=stat()
        guard fstat(fd,&st)==0, (st.st_mode&mode_t(S_IFMT))==mode_t(S_IFREG), st.st_uid==getuid(), fchmod(fd,0o600)==0 else {
            throw PortIssue("Не удалось ограничить доступ к файлу: "+url.lastPathComponent)
        }
    }
    func createIfAbsent(_ name:String, data:Data, list:Bool=false) throws {
        let url=try checkedURL(name,list:list)
        if !(try existsRegular(url)) { try atomicWrite(data,to:url) }
    }
    func read(_ name:String,max:Int=4096) throws -> String {
        let url=try checkedURL(name,list:false)
        guard try existsRegular(url) else { throw PortIssue("Файл отсутствует: "+name) }
        return try PortCore.readText(url,max:max)
    }
    func set(_ name:String,_ value:String) throws {
        try atomicWrite(Data((value+"\n").utf8),to:checkedURL(name,list:false))
    }
    func signal(_ name:String) throws { try atomicWrite(Data(),to:checkedURL(name,list:false)) }
    func removeIfPresent(_ name:String) throws {
        let url=try checkedURL(name,list:false)
        if try existsRegular(url) { guard unlink(url.path)==0 else { throw PortIssue("Не удалось удалить файл: "+name) } }
    }
    func replaceList(_ name:String, normalized:String) throws {
        guard PortCore.lists.contains(name) else { throw PortIssue("Неизвестный список") }
        let target=try checkedURL(name,list:true)
        let backup=try checkedURL(name+".previous",list:true)
        if try existsRegular(target) {
            let previous=try PortCore.readBytes(target,max:32*1024*1024)
            try atomicWrite(previous,to:backup)
        }
        try atomicWrite(Data(normalized.utf8),to:target)
    }
    func listDirectory() throws -> URL {
        try Self.checkDirectory(root,create:false)
        try Self.checkDirectory(lists,create:false)
        return lists
    }
}

/// Tail-only collector for privileged command output. Always drain the pipe
/// but never allocate unbounded memory or accept a stale/partial status line.
struct PortOperationOutput {
    private let limit=64*1024
    private(set) var tail=Data()
    private var truncated=false
    mutating func append(_ bytes:Data) {
        if bytes.count>=limit { tail=Data(bytes.suffix(limit)); truncated=true; return }
        if tail.count+bytes.count>limit {
            tail.removeFirst(tail.count+bytes.count-limit); truncated=true
        }
        tail.append(bytes)
    }
    func finish(marker:String, readFailed:Bool=false) -> (status:Int32,output:String) {
        let text=String(decoding:tail,as:UTF8.self)
        let prefix="\n"+marker
        guard !readFailed, text.hasSuffix("\n"),
              let range=text.range(of:prefix,options:.backwards) else {
            return (1,"Не получено подтверждение завершения операции.")
        }
        let digits=text[range.upperBound..<text.index(before:text.endIndex)]
        guard (1...3).contains(digits.utf8.count), digits.utf8.allSatisfy({ (48...57).contains($0) }),
              let status=Int32(digits), (0...255).contains(status) else {
            return (1,"Некорректное подтверждение завершения операции.")
        }
        let body=String(text[..<range.lowerBound]).trimmingCharacters(in:.whitespacesAndNewlines)
        return (status,(truncated ? "[Вывод сокращён]\n":"")+body)
    }
}

enum PortServicePhase: Equatable { case unknown, stopped, loadedNotReady, ready }
struct PortServiceSnapshot {
    let phase:PortServicePhase
    let installedVersion:String?
    var loaded:Bool { phase == .loadedNotReady || phase == .ready }
    static let unknown=PortServiceSnapshot(phase:.unknown,installedVersion:nil)
    static func parse(exitStatus:Int32, output:String, interfacePresent:Bool, installedVersion:String?) -> PortServiceSnapshot {
        if exitStatus==0 {
            let running=output.split(whereSeparator:\.isNewline).first(where:{
                $0.trimmingCharacters(in:.whitespaces).hasPrefix("state = ")
            })?.trimmingCharacters(in:.whitespaces) == "state = running"
            return PortServiceSnapshot(phase:running && interfacePresent ? .ready:.loadedNotReady,installedVersion:installedVersion)
        }
        let missing=output.contains("Could not find service \"local.yokich.zapretport\" in domain for system")
        return PortServiceSnapshot(phase:missing ? .stopped:.unknown,installedVersion:installedVersion)
    }
}

/// Bounded capture for a local launchctl child. All access to captured bytes
/// is locked; the status UI never waits on launchctl on its main thread.
private final class PortCapture {
    private let lock=NSLock()
    private var bytes=Data()
    private var overflow=false
    func append(_ data:Data) {
        lock.lock(); defer { lock.unlock() }
        if overflow || bytes.count+data.count>64*1024 { overflow=true; return }
        bytes.append(data)
    }
    func result() -> String? {
        lock.lock(); defer { lock.unlock() }
        return overflow ? nil:String(decoding:bytes,as:UTF8.self)
    }
}
enum PortServiceQuery {
    static func installedVersion() -> String? {
        let marker=URL(fileURLWithPath:"/Library/Application Support/ZapretPort/VERSION")
        var st=stat()
        guard lstat(marker.path,&st)==0, st.st_uid==0, (st.st_mode&mode_t(S_IFMT))==mode_t(S_IFREG),
              let text=try? PortCore.readText(marker,max:32) else { return nil }
        let version=text.trimmingCharacters(in:.whitespacesAndNewlines)
        guard version.range(of:#"^[0-9]+\.[0-9]+\.[0-9]+$"#,options:.regularExpression) != nil else { return nil }
        return version
    }
    static func fetch() -> PortServiceSnapshot {
        let process=Process(), pipe=Pipe(), capture=PortCapture()
        let ended=DispatchSemaphore(value:0), drained=DispatchSemaphore(value:0)
        process.executableURL=URL(fileURLWithPath:"/bin/launchctl")
        process.arguments=["print","system/local.yokich.zapretport"]
        process.environment=["LC_ALL":"C","PATH":"/usr/bin:/bin:/usr/sbin:/sbin"]
        process.standardOutput=pipe; process.standardError=pipe
        process.terminationHandler={ _ in ended.signal() }
        do { try process.run() } catch { return .unknown }
        // Close only our parent copy of the write end so the reader sees EOF.
        try? pipe.fileHandleForWriting.close()
        DispatchQueue.global(qos:.utility).async {
            defer { drained.signal() }
            while let data=try? pipe.fileHandleForReading.read(upToCount:4096), !data.isEmpty { capture.append(data) }
        }
        guard ended.wait(timeout:.now()+2) == .success else {
            if process.isRunning { process.terminate() }
            return .unknown
        }
        guard drained.wait(timeout:.now()+1) == .success, let output=capture.result() else { return .unknown }
        return PortServiceSnapshot.parse(exitStatus:process.terminationStatus,output:output,
                                         interfacePresent:if_nametoindex("utun50") != 0,installedVersion:installedVersion())
    }
}

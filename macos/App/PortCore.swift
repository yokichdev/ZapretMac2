import Foundation
import CryptoKit
import Darwin

struct PortIssue: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}
struct Strategy {
    let id: String
    let name: String
}
struct WindowsRecord: Codable {
    let name: String
    let sha256: String
    let engine: String
    let includesLua: Bool
    let gameFilter: Bool
    let youtubeWS: Bool
    let nativePreset: String?
    // A name match never means byte-for-byte or functional equivalence.
    let executableOnMac: Bool
}
enum PortCore {
    static let limitations = "winws2/Lua, GameFilter и YouTube WS не перенесены. Одноимённый профиль Mac — старый нативный профиль, а не конвертация BAT."
    static let fm = FileManager.default
    static let lists = ["list-general.txt", "list-general-user.txt", "list-google.txt", "list-exclude.txt", "list-exclude-user.txt", "ipset-all.txt", "ipset-exclude.txt", "ipset-exclude-user.txt"]
    // Inspect the opened descriptor: no symlink following or blocking on a FIFO.
    static func readBytes(_ url: URL, max: Int, expectedSize: Int? = nil) throws -> Data {
        guard max >= 0 && max < Int.max else { throw PortIssue("Некорректный лимит файла") }
        let fd = open(url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { throw PortIssue("Недоступен обычный файл: "+url.lastPathComponent) }
        defer { close(fd) }
        var initial = stat()
        guard fstat(fd,&initial)==0, (initial.st_mode & mode_t(S_IFMT)) == mode_t(S_IFREG),
              initial.st_size >= 0, initial.st_size <= off_t(max) else {
            throw PortIssue("Нужен обычный файл допустимого размера: "+url.lastPathComponent)
        }
        if let expectedSize, initial.st_size != off_t(expectedSize) {
            throw PortIssue("Изменился размер ресурса: "+url.lastPathComponent)
        }
        var result=Data(); result.reserveCapacity(Int(initial.st_size))
        var bytes=[UInt8](repeating:0,count:65536)
        while true {
            let capacity=min(bytes.count,max-result.count+1)
            let count=bytes.withUnsafeMutableBytes { raw in read(fd,raw.baseAddress,capacity) }
            if count == 0 { break }
            if count < 0 {
                if errno == EINTR { continue }
                throw PortIssue("Ошибка чтения файла: "+url.lastPathComponent)
            }
            guard count <= max-result.count else { throw PortIssue("Файл превысил лимит: "+url.lastPathComponent) }
            result.append(contentsOf:bytes.prefix(count))
        }
        var final=stat()
        guard fstat(fd,&final)==0, final.st_size == initial.st_size, Int(final.st_size)==result.count,
              final.st_mtimespec.tv_sec==initial.st_mtimespec.tv_sec,
              final.st_mtimespec.tv_nsec==initial.st_mtimespec.tv_nsec,
              final.st_ctimespec.tv_sec==initial.st_ctimespec.tv_sec,
              final.st_ctimespec.tv_nsec==initial.st_ctimespec.tv_nsec else {
            throw PortIssue("Файл изменился во время чтения: "+url.lastPathComponent)
        }
        return result
    }
    static func readFileText(_ url: URL, max: Int) throws -> (String,Data) {
        let d = try readBytes(url,max:max)
        guard let raw=String(data:d,encoding:.utf8), !raw.contains("\0") else { throw PortIssue("Нужен текст UTF-8 без NUL: "+url.lastPathComponent) }
        return (raw.hasPrefix("\u{feff}") ? String(raw.dropFirst()) : raw,d)
    }
    static func readText(_ url: URL, max: Int) throws -> String {
        try readFileText(url,max:max).0
    }
    static func catalog(_ payload: URL) throws -> [Strategy] {
        let dir = payload.appendingPathComponent("strategies")
        let files = try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.isRegularFileKey,.isSymbolicLinkKey])
        var result: [Strategy] = []
        for u in files where u.lastPathComponent.hasSuffix(".conf.in") {
            let id = String(u.lastPathComponent.dropLast(8))
            guard id.range(of: #"^general(-[a-z0-9]+)*$"#, options: .regularExpression) != nil else { throw PortIssue("Некорректный ID: " + id) }
            let t = try readText(u, max: 1_000_000)
            guard !t.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw PortIssue("Пустой профиль: " + id) }
            let suffix = id.dropFirst(7).split(separator:"-").joined(separator:" ").uppercased()
            let name = suffix.isEmpty ? "general" : "general (\(suffix))"
            result.append(Strategy(id:id,name:name))
        }
        guard !result.isEmpty else { throw PortIssue("Нет родных профилей Mac") }
        return result.sorted { $0.id.localizedStandardCompare($1.id) == .orderedAscending }
    }
    static func audit(_ dir: URL, native: [Strategy]) throws -> [WindowsRecord] {
        let names = Dictionary(uniqueKeysWithValues: native.map { ($0.name.lowercased(), $0.id) })
        let candidates = try fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil).filter {
            $0.lastPathComponent.range(of: #"^general(?: \([A-Za-z0-9 -]+\))?\.bat$"#, options: [.regularExpression,.caseInsensitive]) != nil
        }.sorted { $0.lastPathComponent.localizedStandardCompare($1.lastPathComponent) == .orderedAscending }
        guard !candidates.isEmpty, candidates.count <= 256 else { throw PortIssue("Нужно от 1 до 256 файлов general*.bat из корня Windows-сборки") }
        return try candidates.map { file in
            let (raw, bytes) = try readFileText(file, max: 256_000)
            let t = raw.lowercased(), name = file.deletingPathExtension().lastPathComponent
            return WindowsRecord(name:name, sha256:SHA256.hash(data: bytes).map{ String(format:"%02x",$0) }.joined(),
                engine:t.contains("winws2.exe") ? "winws2" : (t.contains("winws.exe") ? "winws" : "unknown"),
                includesLua:t.contains("--lua-"),gameFilter:t.contains("%gamefilter"),youtubeWS:t.contains("%youtubews"),
                nativePreset:names[name.lowercased()],executableOnMac:false)
        }
    }
    static func canonicalNetwork(_ input: String) -> String? {
        let parts=input.split(separator:"/",omittingEmptySubsequences:false)
        guard (1...2).contains(parts.count), !parts[0].isEmpty,
              parts.count==1 || (!parts[1].isEmpty && parts[1].utf8.allSatisfy{ (48...57).contains($0) }) else { return nil }
        let ip=String(parts[0])
        // Darwin inet_pton can accept zone identifiers. Only portable literal CIDRs.
        guard ip.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) || $0==58 || $0==46 }) else { return nil }
        func prefix(_ bits:Int)->Int? {
            let p=parts.count==2 ? Int(parts[1]) : bits
            guard let p, (0...bits).contains(p) else { return nil }; return p
        }
        func mask(_ bytes:UnsafeMutableRawBufferPointer,_ prefix:Int) {
            for i in 0..<bytes.count {
                let remain=prefix-i*8
                if remain<=0 { bytes[i]=0 }
                else if remain<8 { bytes[i] &= UInt8(0xff << (8-remain) & 0xff) }
            }
        }
        var printable=[CChar](repeating:0,count:Int(INET6_ADDRSTRLEN))
        var a4=in_addr()
        if inet_pton(AF_INET,ip,&a4)==1 {
            guard let p=prefix(32) else { return nil }
            withUnsafeMutableBytes(of:&a4) { mask($0,p) }
            guard inet_ntop(AF_INET,&a4,&printable,socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
            return String(cString:printable)+"/"+String(p)
        }
        var a6=in6_addr()
        if inet_pton(AF_INET6,ip,&a6)==1 {
            guard let p=prefix(128) else { return nil }
            withUnsafeMutableBytes(of:&a6) { mask($0,p) }
            guard inet_ntop(AF_INET6,&a6,&printable,socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
            return String(cString:printable)+"/"+String(p)
        }
        return nil
    }
    static func normalizeList(_ url: URL, name: String) throws -> String {
        guard lists.contains(name) else { throw PortIssue("Неизвестный вид списка: "+name) }
        let raw=try readText(url,max:8*1024*1024)
        var seen=Set<String>(), lines=[String](), lineNumber=0, failure:PortIssue?
        let isNet=name.hasPrefix("ipset-")
        raw.enumerateLines { row, stop in
            lineNumber += 1
            if lineNumber>200_000 { failure=PortIssue("Превышено допустимое число строк (200 000)"); stop=true; return }
            let trimmed=row.trimmingCharacters(in:.whitespacesAndNewlines)
            if trimmed.isEmpty || trimmed.hasPrefix("#") || trimmed.hasPrefix(";") { return }
            guard trimmed.utf8.allSatisfy({ $0<128 }) else {
                failure=PortIssue("Строка \(lineNumber): ожидается ASCII-домен (Punycode) или IP/CIDR"); stop=true; return
            }
            let line=trimmed.lowercased()
            var normalized:String?
            if isNet { normalized=canonicalNetwork(line) }
            else {
                let exact=line.hasPrefix("^")
                var host=exact ? String(line.dropFirst()) : line
                if host.hasSuffix(".") { host.removeLast() }
                let ok=host.utf8.count<=253 && !host.isEmpty &&
                    host.split(separator:".",omittingEmptySubsequences:false).allSatisfy { label in
                        (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" && label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0==45 }
                    }
                if ok { normalized=(exact ? "^":"")+host }
            }
            guard let normalized else {
                failure=PortIssue("Строка \(lineNumber): ожидается "+(isNet ? "IP-адрес или CIDR":"домен (допустим префикс ^)")); stop=true; return
            }
            if seen.insert(normalized).inserted { lines.append(normalized) }
        }
        if let failure { throw failure }
        return lines.isEmpty ? "" : lines.joined(separator:"\n")+"\n"
    }
    static func json<T:Encodable>(_ x:T) throws -> String {
        let enc=JSONEncoder(); enc.outputFormatting=[.prettyPrinted,.sortedKeys,.withoutEscapingSlashes]
        return String(decoding:try enc.encode(x),as:UTF8.self)
    }
    static func verifyPayload(_ payload: URL, subset: Set<String>? = nil) throws {
        let manifest=Dictionary(uniqueKeysWithValues:TrustedPayload.files.map{ ($0.0,($0.1,$0.2)) })
        let requested=subset ?? Set(manifest.keys)
        guard requested.isSubset(of:Set(manifest.keys)) else { throw PortIssue("Неизвестный ресурс в списке проверки") }
        if subset==nil {
            var st=stat(); var enumerationFailed=false
            guard lstat(payload.path,&st)==0, (st.st_mode&mode_t(S_IFMT))==mode_t(S_IFDIR),
                  let enumerator=fm.enumerator(at:payload,includingPropertiesForKeys:[.isDirectoryKey,.isRegularFileKey,.isSymbolicLinkKey],options:[],errorHandler:{ _,_ in enumerationFailed=true; return false }) else {
                throw PortIssue("Недоступен каталог ресурсов")
            }
            var expectedDirs=Set<String>()
            for path in requested {
                var parent=(path as NSString).deletingLastPathComponent
                while !parent.isEmpty { expectedDirs.insert(parent); parent=(parent as NSString).deletingLastPathComponent }
            }
            var seen=Set<String>()
            for case let url as URL in enumerator {
                let rel=url.pathComponents.dropFirst(payload.pathComponents.count).joined(separator:"/")
                let v=try url.resourceValues(forKeys:[.isDirectoryKey,.isRegularFileKey,.isSymbolicLinkKey])
                guard v.isSymbolicLink != true else { throw PortIssue("Символическая ссылка в ресурсах: "+rel) }
                if v.isDirectory==true {
                    guard expectedDirs.contains(rel) else { throw PortIssue("Неизвестный каталог ресурсов: "+rel) }
                } else {
                    guard v.isRegularFile==true, requested.contains(rel) else { throw PortIssue("Неизвестный ресурс: "+rel) }
                    seen.insert(rel)
                }
            }
            guard !enumerationFailed, seen==requested else { throw PortIssue("Не все ресурсы присутствуют в пакете") }
        }
        for rel in requested.sorted() {
            guard let (want,size)=manifest[rel] else { throw PortIssue("Неизвестный ресурс: "+rel) }
            let data=try readBytes(payload.appendingPathComponent(rel),max:size,expectedSize:size)
            let got=SHA256.hash(data:data).map{String(format:"%02x",$0)}.joined()
            guard want==got else { throw PortIssue("Не совпадает контрольная сумма: "+rel) }
        }
    }
    static func inspect(_ payload: URL) throws -> String {
        try verifyPayload(payload)
        var summary:[String]=["SHA-256: "+String(TrustedPayload.files.count)+" ресурсов ОК"]
        let native = try catalog(payload)
        summary.append("Профили Mac: "+String(native.count))
        let rows = try JSONDecoder().decode([WindowsRecord].self,from:readBytes(payload.appendingPathComponent("windows-audit.json"),max:500000))
        guard Set(rows.map{$0.name}).count == rows.count && !rows.contains(where:{$0.executableOnMac}) else { throw PortIssue("Некорректный каталог Windows") }
        let ids = Set(native.map{$0.id})
        guard rows.compactMap({$0.nativePreset}).allSatisfy(ids.contains) else { throw PortIssue("Каталог ссылается на отсутствующий пресет Mac") }
        summary.append("Профили Windows: "+String(rows.count)+" (только анализ)")
        for n in lists {
            _ = try normalizeList(payload.appendingPathComponent("default-lists").appendingPathComponent(n), name:n)
        }
        summary.append("Встроенные списки: "+String(lists.count)+" ОК")
        summary.append("Сеть и служба не запускались.")
        return summary.joined(separator:"\n")
    }
    static func run(_ args: [String], payload: URL) throws {
        if args == ["--help"] { print("ZapretPort: --doctor | --catalog | --audit-windows DIR | --check-list KIND FILE | --limits\nKIND: "+lists.joined(separator:", ")); return }
        if args == ["--doctor"] { print(try inspect(payload)); return }
        if args == ["--limits"] { print(limitations); return }
        if args == ["--catalog"] {
            try verifyPayload(payload)
            let bundled = try readText(payload.appendingPathComponent("windows-audit.json"),max:500000)
            let rows = try JSONDecoder().decode([WindowsRecord].self,from:Data(bundled.utf8))
            let native=try catalog(payload)
            print("Mac: \(native.count) | Windows: \(rows.count)")
            for row in rows { print("\(row.name)\t\(row.engine)\t"+(row.nativePreset.map{"Mac (не эквивалент): "+$0} ?? "Нет профиля для Mac")) }
            return
        }
        if args.count==2 && args[0]=="--audit-windows" { try verifyPayload(payload); print(try json(audit(URL(fileURLWithPath:args[1]),native:catalog(payload)))); return }
        if args.count==3 && args[0]=="--check-list" { let s=try normalizeList(URL(fileURLWithPath:args[2]),name:args[1]); print("OK: \(s.split(separator:"\n").count)"); return }
        throw PortIssue("Неизвестная команда. См. --help.")
    }
}

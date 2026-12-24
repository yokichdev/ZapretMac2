import Foundation
import CryptoKit
import Darwin

struct PortIssue: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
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
    static func readFileText(_ url: URL, max: Int) throws -> (String,Data) {
        let v = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard v.isRegularFile == true, v.isSymbolicLink != true, let size = v.fileSize, size <= max else { throw PortIssue("Нужен обычный файл размером до \(max) байт: \(url.lastPathComponent)") }
        let d = try Data(contentsOf: url)
        guard d.count <= max, let raw = String(data: d, encoding: .utf8), !raw.contains("\0") else { throw PortIssue("Нужен текст UTF-8 без NUL: \(url.lastPathComponent)") }
        return (raw.hasPrefix("\u{feff}") ? String(raw.dropFirst()) : raw, d)
    }
    static func readText(_ url: URL, max: Int) throws -> String {
        return try readFileText(url, max:max).0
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
    static func normalizeList(_ url: URL, name: String) throws -> String {
        guard lists.contains(name) else { throw PortIssue("Неизвестный вид списка: " + name) }
        let raw = try readText(url,max:8*1024*1024)
        var seen = Set<String>(), lines = [String]()
        let isNet = name.hasPrefix("ipset-")
        for (i,row) in raw.components(separatedBy:"\n").enumerated() {
            let line = row.trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
            if line.isEmpty || line.hasPrefix("#") { continue }
            let ok: Bool
            if isNet {
                let p = line.split(separator:"/", omittingEmptySubsequences:false)
                var a4=in_addr(), a6=in6_addr()
                let ip = String(p[0]); let bits = inet_pton(AF_INET,ip,&a4)==1 ? 32 : (ip.utf8.allSatisfy{ (48...57).contains($0) || (97...102).contains($0) || $0 == 58 || $0 == 46 } && inet_pton(AF_INET6,ip,&a6)==1 ? 128 : 0)
                let prefix = p.count == 2 ? Int(p[1]) : bits
                ok = bits>0 && p.count<=2 && (p.count==1 || p[1].allSatisfy{ $0.isASCII && $0.isNumber }) && (0...bits).contains(prefix ?? -1)
            } else {
                let s = line.hasPrefix("^") ? String(line.dropFirst()) : line
                ok = s.utf8.count<=253 && s.split(separator:".",omittingEmptySubsequences:false).allSatisfy { label in
                    (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" && label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
                } && !s.isEmpty
            }
            guard ok else { throw PortIssue("Строка \(i+1): ожидается " + (isNet ? "IP-адрес или CIDR" : "домен (допустим префикс ^)")) }
            if seen.insert(line).inserted { lines.append(line) }
        }
        return lines.isEmpty ? "" : lines.joined(separator:"\n")+"\n"
    }
    static func json<T:Encodable>(_ x:T) throws -> String {
        let enc=JSONEncoder(); enc.outputFormatting=[.prettyPrinted,.sortedKeys,.withoutEscapingSlashes]
        return String(decoding:try enc.encode(x),as:UTF8.self)
    }
    static func inspect(_ payload: URL) throws -> String {
        var summary:[String]=[]
        for (rel,want,size) in TrustedPayload.files {
            let item = payload.appendingPathComponent(rel)
            let v = try item.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey,.fileSizeKey])
            guard v.isRegularFile == true, v.isSymbolicLink != true, v.fileSize == size else { throw PortIssue("Некорректный ресурс: "+rel) }
            let data = try Data(contentsOf:item)
            guard data.count == size else { throw PortIssue("Изменился размер ресурса: "+rel) }
            let got = SHA256.hash(data:data).map{ String(format:"%02x",$0) }.joined()
            guard want == got else { throw PortIssue("Не совпадает контрольная сумма: "+rel) }
        }
        summary.append("SHA-256: "+String(TrustedPayload.files.count)+" ресурсов ОК")
        let native = try catalog(payload)
        summary.append("Профили Mac: "+String(native.count))
        let rows = try JSONDecoder().decode([WindowsRecord].self,from:Data(contentsOf:payload.appendingPathComponent("windows-audit.json")))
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
            let bundled = try readText(payload.appendingPathComponent("windows-audit.json"),max:500000)
            let rows = try JSONDecoder().decode([WindowsRecord].self,from:Data(bundled.utf8))
            let native=try catalog(payload)
            print("Mac: \(native.count) | Windows: \(rows.count)")
            for row in rows { print("\(row.name)\t\(row.engine)\t"+(row.nativePreset.map{"Mac (не эквивалент): "+$0} ?? "Нет профиля для Mac")) }
            return
        }
        if args.count==2 && args[0]=="--audit-windows" { print(try json(audit(URL(fileURLWithPath:args[1]),native:catalog(payload)))); return }
        if args.count==3 && args[0]=="--check-list" { let s=try normalizeList(URL(fileURLWithPath:args[2]),name:args[1]); print("OK: \(s.split(separator:"\n").count)"); return }
        throw PortIssue("Неизвестная команда. См. --help.")
    }
}

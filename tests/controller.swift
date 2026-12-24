// Local Swift regression tests. No AppKit windows, admin rights, or live network.
import Foundation
import Darwin

@main
struct ControllerChecks {
    static func bad(_ body:()throws->Void) {
        do { try body(); fatalError("Expected failure") } catch { }
    }
    static func expect(_ value:Bool,_ message:String) {
        if !value { fatalError(message) }
    }
    static func main() throws {
        let fm=FileManager.default
        let base=fm.temporaryDirectory.appendingPathComponent("zport-controller-"+UUID().uuidString,isDirectory:true)
        try fm.createDirectory(at:base,withIntermediateDirectories:false)
        defer { try? fm.removeItem(at:base) }
        let root=base.appendingPathComponent("state",isDirectory:true)
        let store=PortStateStore(root:root)
        try store.prepare()
        var st=stat(); expect(lstat(root.path,&st)==0 && (st.st_mode&0o777)==0o700,"Private root")
        try store.createIfAbsent("selected-strategy",data:Data("general\n".utf8))
        try store.createIfAbsent("selected-strategy",data:Data("should-not-overwrite".utf8))
        expect(try store.read("selected-strategy")=="general\n","Preserve state")
        try store.set("selected-strategy","general-alt")
        expect(try store.read("selected-strategy")=="general-alt\n","Write state")
        try store.replaceList("list-general.txt",normalized:"example.org\n")
        try store.replaceList("list-general.txt",normalized:"example.net\n")
        let lists=try store.listDirectory()
        expect(try PortCore.readText(lists.appendingPathComponent("list-general.txt.previous"),max:100)=="example.org\n","Backup")
        let outside=base.appendingPathComponent("outside")
        try Data("outside".utf8).write(to:outside)
        let link=root.appendingPathComponent("link")
        try fm.createSymbolicLink(at:link,withDestinationURL:outside)
        bad { _=try store.read("link") }
        bad { try store.set("link","overwrite") }
        expect(try PortCore.readText(outside,max:100)=="outside","Symlink untouched")
        let fifo=base.appendingPathComponent("fifo")
        expect(mkfifo(fifo.path,mode_t(0o600))==0,"FIFO fixture")
        bad { _=try PortCore.readBytes(fifo,max:5) }
        bad { _=try PortCore.readBytes(outside,max:2) }
        expect(try PortCore.readBytes(outside,max:7,expectedSize:7).count==7,"Bounded descriptor")
        let backup=lists.appendingPathComponent("list-general.txt.previous")
        try fm.removeItem(at:backup)
        try fm.createSymbolicLink(at:backup,withDestinationURL:outside)
        bad { try store.replaceList("list-general.txt",normalized:"must-not-replace\n") }
        expect(try PortCore.readText(lists.appendingPathComponent("list-general.txt"),max:100)=="example.net\n","Failed backup preserves source")
        expect(PortCore.canonicalNetwork("10.10.1.1/24")=="10.10.1.0/24","IPv4 canonicalization")
        expect(PortCore.canonicalNetwork("2001:db8:0:0::1/32")=="2001:db8::/32","IPv6 canonicalization")
        expect(PortCore.canonicalNetwork("2001:db8::1%en0")==nil,"Scoped literal rejected")
        let list=base.appendingPathComponent("dedup")
        try Data("10.10.1.1/24\r\n10.10.1.0/24\n2001:db8::1/32\n2001:db8:0:0::/32\n".utf8).write(to:list)
        expect(try PortCore.normalizeList(list,name:"ipset-exclude-user.txt")=="10.10.1.0/24\n2001:db8::/32\n","Semantic dedup")
        try Data("Example.COM.\nexample.com\n; comment\n".utf8).write(to:list)
        expect(try PortCore.normalizeList(list,name:"list-general.txt")=="example.com\n","Domain canonicalization")
        try Data("K.example".utf8).write(to:list)
        bad { _=try PortCore.normalizeList(list,name:"list-general.txt") }
        var result=PortOperationOutput()
        result.append(Data(repeating:65,count:100_000))
        result.append(Data("\nPRIVATE_MARKER=0\n".utf8))
        expect(result.tail.count<=64*1024,"Bounded output")
        expect(result.finish(marker:"PRIVATE_MARKER=").status==0,"Valid final marker")
        result.append(Data("trailing".utf8))
        expect(result.finish(marker:"PRIVATE_MARKER=").status != 0,"Trailing noise rejected")
        var malformed=PortOperationOutput()
        malformed.append(Data("\nPRIVATE_MARKER=0evil\n".utf8))
        expect(malformed.finish(marker:"PRIVATE_MARKER=").status != 0,"Malformed status rejected")
        let unavailable=PortServiceSnapshot.parse(exitStatus:1,output:"Permission denied",interfacePresent:false,installedVersion:nil)
        expect(unavailable.phase == .unknown,"Query error not interpreted as stopped")
        let stopped=PortServiceSnapshot.parse(exitStatus:113,output:"Could not find service \"local.yokich.zapretport\" in domain for system",interfacePresent:false,installedVersion:nil)
        expect(stopped.phase == .stopped,"Known absent")
        expect(PortServiceSnapshot.parse(exitStatus:0,output:"state = running",interfacePresent:false,installedVersion:"0.1.4").phase == .loadedNotReady,"No interface")
        expect(PortServiceSnapshot.parse(exitStatus:0,output:"state = running",interfacePresent:true,installedVersion:"0.1.4").phase == .ready,"Ready hint")
        print("Controller state, integrity, list and result regression checks passed")
    }
}

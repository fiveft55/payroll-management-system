using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PayrollMini
{
    // ===== Enums: variants for the project =====
    public enum Role { Admin, HR, Employee }
    public enum LeaveStatus { Pending, Approved, Rejected }
    public enum LeaveType { Annual, Sick, Unpaid }

    // ===== Models and methods for the projects =====
    
    // User class defined
    public class User {
        public string Username { get; set; } = "";
        public string PasswordHash { get; set; } = "";
        [JsonConverter(typeof(JsonStringEnumConverter))] public Role Role { get; set; }
        public string EmployeeId { get; set; } = ""; // for Employee role
    }

    // employees class with its properties
    public class Employee {
        public string EmployeeId { get; set; } = "";
        public string Name { get; set; } = "";
        public string Position { get; set; } = "";
        public string Department { get; set; } = "";
        public decimal BaseSalary { get; set; }
        public decimal HourlyRate { get; set; }
        public decimal LeaveBalance { get; set; } = 20m;
    }

    //  Attendance class
    public class AttendanceEntry {
        public string EmployeeId { get; set; } = "";
        public DateTime Date { get; set; }
        public decimal Hours { get; set; }
    }

    // Leave request portal for employees to hr
    public class LeaveRequest {
        public string RequestId { get; set; } = Guid.NewGuid().ToString("N");
        public string EmployeeId { get; set; } = "";
        [JsonConverter(typeof(JsonStringEnumConverter))] public LeaveType Type { get; set; }
        public DateTime Start { get; set; }
        public DateTime End { get; set; }
        public decimal DaysRequested { get; set; }
        [JsonConverter(typeof(JsonStringEnumConverter))] public LeaveStatus Status { get; set; } = LeaveStatus.Pending;
        public string Notes { get; set; } = "";
    }

    // sets benefit plan to employees by HR
    public class BenefitPlan {
        public string PlanId { get; set; } = "DEFAULT";
        public string Name { get; set; } = "Standard";
        public decimal InsurancePct { get; set; } = 0.02m;
        public decimal RetirementPct { get; set; } = 0.03m;
        public decimal OtherPct { get; set; } = 0.00m;
    }
    public class TaxConfig { public decimal IncomeTaxPct { get; set; } = 0.15m; } // helps to set tax %

    // Payroll feature
    public class PayrollRecord {
        public string EmployeeId { get; set; } = "";
        public string Period { get; set; } = ""; // yyyy-mm
        public decimal BaseSalary { get; set; }
        public decimal HoursWorked { get; set; }
        public decimal HourlyRate { get; set; }
        public decimal Gross { get; set; }
        public decimal Tax { get; set; }
        public decimal Benefits { get; set; }
        public decimal NetPay { get; set; }
        public DateTime GeneratedAt { get; set; } = DateTime.Now;
    }

    // ===== Database root =====
    public class Database {
        public List<User> Users { get; set; } = new();
        public List<Employee> Employees { get; set; } = new();
        public List<AttendanceEntry> Attendance { get; set; } = new();
        public List<LeaveRequest> Leaves { get; set; } = new();
        public List<PayrollRecord> Payrolls { get; set; } = new();
        public List<BenefitPlan> BenefitPlans { get; set; } = new();
        public TaxConfig Tax { get; set; } = new();
    }

    // ===== Persistence with AES encryption ===== stores all the encrpted data in payroll_db.enc
    public static class DataStore
    {
        public static string PathEnc = "payroll_db.enc"; // encrypted binary
        public static string Passphrase = "CHANGE_ME_TO_A_STRONG_SECRET_32+"; // <<< change this
        public static Database DB { get; private set; } = new();

        public static void LoadOrInit()
        {
            if (!File.Exists(PathEnc)) { InitDefaults(); Save(); Console.WriteLine("New encrypted DB created. Admin: admin/admin123"); return; }
            
            // exception handler for database
            try {
                var blob = File.ReadAllBytes(PathEnc);
                DB = JsonSerializer.Deserialize<Database>(Decrypt(blob), Options()) ?? new Database();
                
                if (DB.Users.Count == 0) EnsureAdmin();
                if (DB.BenefitPlans.Count == 0) EnsureDefaultPlan();
            } catch {
                Console.WriteLine("DB corrupted or wrong key. Creating fresh DB.");
                InitDefaults(); Save();
            }
        }

        // save feature
        public static void Save()
        {
            var json = JsonSerializer.Serialize(DB, Options());
            var blob = Encrypt(Encoding.UTF8.GetBytes(json)); // encrypts data into blob format
            File.WriteAllBytes(PathEnc, blob);
        }

        // initializing database, checking for default admin data
        static void InitDefaults() { DB = new Database(); EnsureAdmin(); EnsureDefaultPlan(); }

        //  set a default login for the management system
        static void EnsureAdmin() {
            if (!DB.Users.Any(u => u.Role == Role.Admin))
                DB.Users.Add(new User { Username = "admin", PasswordHash = Hash("admin123"), Role = Role.Admin });
        }

        // set the default plan for the benefits
        static void EnsureDefaultPlan() {
            if (!DB.BenefitPlans.Any(p => p.PlanId == "DEFAULT")) DB.BenefitPlans.Add(new BenefitPlan());
        }
        static JsonSerializerOptions Options() => new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };

        // === AES-GCM helpers (compact) ===
        static byte[] Encrypt(byte[] plain)
        {
            using var kdf = new Rfc2898DeriveBytes(Passphrase, 16, 100000, HashAlgorithmName.SHA256); // data encryption using SHA-256 Algo
            var salt = kdf.Salt; 
            var key = kdf.GetBytes(32);
            
            using var aes = new AesGcm(key); // new aes-symmetric encryption here.
            var nonce = RandomBytes(12);
            var cipher = new byte[plain.Length];
            var tag = new byte[16];
            aes.Encrypt(nonce, plain, cipher, tag);
            
            using var ms = new MemoryStream();
            using var bw = new BinaryWriter(ms);
            
            bw.Write(salt.Length); bw.Write(salt);
            bw.Write(nonce.Length); bw.Write(nonce);
            bw.Write(tag.Length); bw.Write(tag);
            bw.Write(cipher.Length); bw.Write(cipher);
            
            return ms.ToArray();
        }
        static byte[] Decrypt(byte[] blob)
        {
            using var br = new BinaryReader(new MemoryStream(blob));
            var sl = br.ReadInt32(); var salt = br.ReadBytes(sl);
            var nl = br.ReadInt32(); var nonce = br.ReadBytes(nl);
            var tl = br.ReadInt32(); var tag = br.ReadBytes(tl);
            var cl = br.ReadInt32(); var cipher = br.ReadBytes(cl);
            
            using var kdf = new Rfc2898DeriveBytes(Passphrase, salt, 100000, HashAlgorithmName.SHA256);
            var key = kdf.GetBytes(32);
            var plain = new byte[cipher.Length];
            
            using var aes = new AesGcm(key);
            aes.Decrypt(nonce, cipher, tag, plain);
            
            return plain;
        }
        static byte[] RandomBytes(int n) { var b = new byte[n]; RandomNumberGenerator.Fill(b); return b; } // random blob-data generator

        // === Password hash ===
        public static string Hash(string s) { using var sha = SHA256.Create(); return Convert.ToHexString(sha.ComputeHash(Encoding.UTF8.GetBytes(s))); }
    }

    // ===== Input helpers =====
    public static class Inp
    {
        public static string S(string label, bool req = true) {
            while (true) { Console.Write($"{label}: "); // loop to handle inp
            var s = Console.ReadLine() ?? ""; 
            if (!req || s.Trim() != "") return s.Trim(); Console.WriteLine("Required."); 
            }
        }
        public static decimal D(string label, decimal min = 0, decimal max = 1_000_000) {
            while (true) { Console.Write($"{label}: "); if (decimal.TryParse(Console.ReadLine(), out var v) && v>=min && v<=max) return v; Console.WriteLine("Invalid number."); }
        }
        public static int I(string label, int min=0, int max=999999) {
            while (true) { Console.Write($"{label}: "); if (int.TryParse(Console.ReadLine(), out var v) && v>=min && v<=max) return v; Console.WriteLine("Invalid number."); }
        }
        public static DateTime T(string label) {
            while (true) { Console.Write($"{label} (yyyy-mm-dd): "); if (DateTime.TryParse(Console.ReadLine(), out var v)) return v; Console.WriteLine("Invalid date."); }
        }
    }

    // ===== Services (compact menus) =====

    // login window
    public static class Auth {
        public static User? Login() {
            Console.Clear();
            Console.WriteLine("\n+-------------------------------------------------------------------------+");
            Console.WriteLine("\n+-------------------------------- Login ----------------------------------+");
            Console.WriteLine("\n+-------------------------------------------------------------------------+");
            
            var u = Inp.S("Username");
            var p = Inp.S("Password");
            var user = DataStore.DB.Users.FirstOrDefault(x => x.Username.Equals(u, StringComparison.OrdinalIgnoreCase));
            
            if (user == null || user.PasswordHash != DataStore.Hash(p)) { Console.WriteLine("Invalid."); return null; }
            return user;
        }
    }

    public static class AdminMenu
    {
        public static void Show(User me) {
            while (true) {
                Console.Clear();
                Console.WriteLine("\n+ ------------------------------------------------------------------------- +");
                Console.WriteLine("\n+ -------------------------------- ADMIN ---------------------------------- +");
                Console.WriteLine("\n+ ------------------------------------------------------------------------- +");
                Console.WriteLine("\n [Admin: Console] \n 1: AddUser | 2: EditUser | 3: DeleteUser | 4: ListUsers | 0: Logout");

                // Swutch case to accept a single prompt
                switch (Inp.I("Choice",0,4)) {
                    case 1: Add(); break;
                    case 2: Edit(); break;
                    case 3: Del(); break;
                    case 4: List(); break;
                    default: return;
                }
            }
        }

        // add function for admin
        static void Add() {
            var u = Inp.S("Username");
            if (DataStore.DB.Users.Any(x=>x.Username.Equals(u,StringComparison.OrdinalIgnoreCase))){ Console.WriteLine("Exists."); return; }
            Console.WriteLine("[Role] 1: HR | 2: Employee"); var r = Inp.I("Pick",1,2);
            var role = (r==1)?Role.HR:Role.Employee;
            var pwd = Inp.S("Password");
            var user = new User { Username=u, PasswordHash=DataStore.Hash(pwd), Role=role };
            if (role==Role.Employee) {
                var exists = Inp.S("Link EmpId (blank=create)", false);
                if (string.IsNullOrWhiteSpace(exists)) {
                    var id="E"+(DataStore.DB.Employees.Count+1).ToString("D3");
                    DataStore.DB.Employees.Add(new Employee {
                        EmployeeId=id, Name=Inp.S("Name"), Position=Inp.S("Position"),
                        Department=Inp.S("Department"), BaseSalary=Inp.D("Base Salary"), HourlyRate=Inp.D("Hourly Rate")
                    });
                    user.EmployeeId=id;
                } else if (DataStore.DB.Employees.Any(e=>e.EmployeeId==exists)) user.EmployeeId=exists;
                else { Console.WriteLine("Emp not found."); return; }
            }
            DataStore.DB.Users.Add(user); DataStore.Save(); Console.WriteLine("User added.");
        }

        // edit function for admin
        static void Edit() {
            var u = Inp.S("Username");
            var user = DataStore.DB.Users.FirstOrDefault(x=>x.Username.Equals(u,StringComparison.OrdinalIgnoreCase));
            
            if (user==null){ Console.WriteLine("Not found."); return; }
            Console.WriteLine("1: Password | 2: Role | 3: LinkEmp"); 
            var c=Inp.I("Pick",1,3);
            
            if (c==1) user.PasswordHash=DataStore.Hash(Inp.S("New Password"));
            else if (c==2){ Console.WriteLine("0: Admin | 1: HR | 2: Employee"); user.Role=(Role)Inp.I("Role",0,2); }
            else user.EmployeeId = Inp.S("EmpId(blank=unlink)",false);
            
            DataStore.Save(); 
            Console.WriteLine("Updated.");
        }

        // delete function for admin
        static void Del() {
            var u = Inp.S("Username");
            var user = DataStore.DB.Users.FirstOrDefault(x=>x.Username.Equals(u,StringComparison.OrdinalIgnoreCase));
            
            if (user==null){ Console.WriteLine("Not found."); return; }
            if (user.Role==Role.Admin){ Console.WriteLine("Cannot delete Admin."); return; }
            DataStore.DB.Users.Remove(user); DataStore.Save(); Console.WriteLine("Deleted.");
        }

        // list function for admin
        static void List() {
            foreach (var x in DataStore.DB.Users) Console.WriteLine($" + | {x.Username} | {x.Role} | Emp={x.EmployeeId}");
            Console.ReadLine();
        }
    }


    // HR menu and other functions
    public static class HRMenu
    {
        public static void Show(User me) {
            while (true) {
                Console.Clear();
                Console.WriteLine("\n+ ------------------------------------------------------------------------- +");
                Console.WriteLine("\n+ ------------------------------- HRMenu ---------------------------------- +");
                Console.WriteLine("\n+ ------------------------------------------------------------------------- +");
                Console.WriteLine("\n[HR Console] 1: Employees | 2: Attendance | 3: Leaves | 4: Payroll | 5: Tax/Benefits | 0: Logout");
                
                switch (Inp.I("Choice",0,5)) {
                    case 1: EmpCrud(); break; 
                    case 2: Att(); break; 
                    case 3: Leaves(); break;
                    case 4: Payroll(); break; 
                    case 5: TaxBenefits(); break; 
                    default: return;
                }
            }
        }

        // Simple CRUD method for employee management
        static void EmpCrud() {
            Console.WriteLine("1: Add | 2: Edit | 3: Del | 4: List"); 
            var c = Inp.I("Pick",1,4);
            
            if (c == 1){
                var id="E"+(DataStore.DB.Employees.Count+1).ToString("D3");

                DataStore.DB.Employees.Add(new Employee{
                    EmployeeId=id, Name=Inp.S("Name"), Position=Inp.S("Position"),
                    Department=Inp.S("Department"), BaseSalary=Inp.D("Base Salary"), HourlyRate=Inp.D("Hourly Rate")
                });
                DataStore.Save(); Console.WriteLine($"Added {id}.");
            } else if (c == 2){
                var id=Inp.S("EmpId"); var e=DataStore.DB.Employees.FirstOrDefault(x=>x.EmployeeId==id);
                if (e==null){ Console.WriteLine("Not found."); return; }
                
                Console.WriteLine("1: Name | 2: Position | 3: Department | 4: Base | 5: Hourly | 6: LeaveBal"); 
                var f=Inp.I("Field",1,6);

                if (f==1) e.Name=Inp.S("New");
                else if (f==2) e.Position=Inp.S("New");
                else if (f==3) e.Department=Inp.S("New");
                else if (f==4) e.BaseSalary=Inp.D("New",0);
                else if (f==5) e.HourlyRate=Inp.D("New",0);
                else e.LeaveBalance=Inp.D("New",0);

                DataStore.Save(); Console.WriteLine("Updated.");
            } else if (c == 3){
                var id = Inp.S("EmpId"); 
                var e=DataStore.DB.Employees.FirstOrDefault(x=>x.EmployeeId==id);

                if (e==null){ Console.WriteLine("Not found."); return; }
                if (DataStore.DB.Users.Any(u=>u.EmployeeId==id)){ Console.WriteLine("Linked to user. Cannot delete."); return; }
                DataStore.DB.Employees.Remove(e); DataStore.Save(); 
                Console.WriteLine("Deleted.");
            } else {
                foreach (var e in DataStore.DB.Employees) Console.WriteLine($"{e.EmployeeId} | {e.Name} | {e.Position} | {e.Department} | Base={e.BaseSalary:C} Hourly={e.HourlyRate:C} Leave={e.LeaveBalance}");
            }
            Console.ReadLine(); // pauses the screen especially used to list data
        }

        // attendance function for hr to manage
        static void Att() {
            Console.WriteLine("1: Add | 2: ListByEmp"); 
            var c = Inp.I("Pick",1,2);
            
            if (c == 1){
                var id=Inp.S("EmpId"); 
                if (!DataStore.DB.Employees.Any(e=>e.EmployeeId==id)){ Console.WriteLine("No Emp."); return; }
                
                DataStore.DB.Attendance.Add(new AttendanceEntry{ EmployeeId=id, Date=Inp.T("Date"), Hours=Inp.D("Hours",0,24) });
                DataStore.Save(); Console.WriteLine("Recorded.");
            } else {
                var id=Inp.S("EmpId");
                var q=DataStore.DB.Attendance.Where(a=>a.EmployeeId==id).OrderBy(a=>a.Date).ToList();

                if (!q.Any()){ Console.WriteLine("None."); return; }

                foreach (var a in q) Console.WriteLine($"{a.Date:yyyy-MM-dd} : {a.Hours}h");
                
                Console.WriteLine($"Total: {q.Sum(x=>x.Hours)}h");
            }

            Console.ReadLine(); // pauses the screen
        }

        // Leaves approval managment system
        static void Leaves() {
            Console.WriteLine("1: Pending | 2: Approve | 3: Reject | 4: AllByEmp"); 
            var c = Inp.I("Pick",1,4);
            
            if (c == 1){
                var p=DataStore.DB.Leaves.Where(l=>l.Status==LeaveStatus.Pending).ToList();
                if (!p.Any()){ Console.WriteLine("None."); return; }

                foreach (var l in p) Console.WriteLine($"{l.RequestId} | {l.EmployeeId} | {l.Type} {l.Start:yyyy-MM-dd}..{l.End:yyyy-MM-dd} Days={l.DaysRequested}");
            
            } else if (c==2 || c==3){
                var id=Inp.S("RequestId"); 
                var lr=DataStore.DB.Leaves.FirstOrDefault(x=>x.RequestId==id);
                
                if (lr == null || lr.Status!=LeaveStatus.Pending){ Console.WriteLine("Not found/pending."); return; }
                lr.Status = (c == 2)?LeaveStatus.Approved:LeaveStatus.Rejected;
                
                if (lr.Status == LeaveStatus.Approved && lr.Type!=LeaveType.Unpaid){
                    var e = DataStore.DB.Employees.FirstOrDefault(x=>x.EmployeeId==lr.EmployeeId);
                    if (e!=null) e.LeaveBalance=Math.Max(0, e.LeaveBalance-lr.DaysRequested);
                }
                DataStore.Save(); Console.WriteLine("Updated.");
            } else {
                var emp = Inp.S("EmpId");
                var ls = DataStore.DB.Leaves.Where(l=>l.EmployeeId==emp).OrderByDescending(l=>l.Start).ToList();
                
                if (!ls.Any()){ Console.WriteLine("None."); return; }
                foreach (var l in ls) Console.WriteLine($"{l.RequestId} | {l.Type} {l.Start:yyyy-MM-dd}..{l.End:yyyy-MM-dd} Days={l.DaysRequested} | {l.Status}");
            }

            Console.ReadLine();
        }

        // Payroll management system
        static void Payroll() {
            Console.WriteLine("1: Generate | 2: ListByEmp"); 
            var c = Inp.I("Pick",1,2);
            
            if ( c== 1){
                var period=Inp.S("Period (YYYY-MM)");
                var target=Inp.S("EmpId (Blank: Def)", false);
                var emps = string.IsNullOrWhiteSpace(target) ? DataStore.DB.Employees : DataStore.DB.Employees.Where(e=>e.EmployeeId==target).ToList();
                
                if (!emps.Any()){ Console.WriteLine("No employees."); return; }
                (int Y,int M) = ParsePeriod(period); var s=new DateTime(Y,M,1); var eom=s.AddMonths(1).AddDays(-1);

                foreach (var e in emps){
                    var hours = DataStore.DB.Attendance.Where(a=>a.EmployeeId==e.EmployeeId && a.Date>=s && a.Date<=eom).Sum(a=>a.Hours);
                    var gross = e.BaseSalary + hours * e.HourlyRate;
                    var plan = DataStore.DB.BenefitPlans.FirstOrDefault(p=>p.PlanId=="DEFAULT")!;
                    var benefits = gross * (plan.InsurancePct+plan.RetirementPct+plan.OtherPct);
                    var tax = gross * DataStore.DB.Tax.IncomeTaxPct;
                    var net = gross - tax-benefits;
                    
                    DataStore.DB.Payrolls.RemoveAll(p=>p.EmployeeId==e.EmployeeId && p.Period==period);
                    DataStore.DB.Payrolls.Add(new PayrollRecord{
                        EmployeeId = e.EmployeeId, Period = period, BaseSalary = e.BaseSalary, HoursWorked = hours, HourlyRate = e.HourlyRate,
                        Gross = Math.Round(gross,2), Tax = Math.Round(tax,2), Benefits = Math.Round(benefits,2), NetPay = Math.Round(net,2)
                    });
                }
                DataStore.Save(); 
                Console.WriteLine("Payroll generated.");
            } else {
                var emp = Inp.S("EmpId");
                var list = DataStore.DB.Payrolls.Where(p=>p.EmployeeId==emp).OrderByDescending(p=>p.Period).ToList();
                
                if (!list.Any()){ Console.WriteLine("None."); return; }
                foreach (var p in list) Console.WriteLine($"{p.Period} | Gross={p.Gross:C} Tax={p.Tax:C} Ben={p.Benefits:C} Net={p.NetPay:C}");
            }

            Console.ReadLine();

        }
        static (int,int) ParsePeriod(string period){
            var t=period.Split('-'); 
            if(t.Length!=2 || !int.TryParse(t[0], out int y) || !int.TryParse(t[1], out int m) || m<1||m>12) throw new Exception("Invalid period. Use yyyy-mm");
            
            return (y,m);
        }

        //  Tax Benefits for HR to manage
        static void TaxBenefits() {
            Console.WriteLine("1: Set Tax % | 2: Set DefaultPlan | 3: Show Plan");
            var c = Inp.I("Pick",1,3);
            if (c == 1){ 
                DataStore.DB.Tax.IncomeTaxPct = Inp.D("Income Tax %",0,60)/100m; DataStore.Save(); 
                Console.WriteLine("Tax updated."); 
            }
            else if (c == 2){
                var ins=Inp.D("Insurance %",0,100)/100m; 
                var ret=Inp.D("Retirement %",0,100)/100m; 
                var oth=Inp.D("Other %",0,100)/100m;
                
                var p = DataStore.DB.BenefitPlans.First(p=>p.PlanId=="DEFAULT");
                p.InsurancePct = ins; 
                p.RetirementPct = ret; 
                p.OtherPct = oth; 
                
                DataStore.Save(); 
                Console.WriteLine("Plan updated.");
            } else {
                var p=DataStore.DB.BenefitPlans.First(p=>p.PlanId=="DEFAULT");
                Console.WriteLine($"DEFAULT | {p.Name} | Ins={p.InsurancePct:P} Ret={p.RetirementPct:P} Oth={p.OtherPct:P} | Tax={DataStore.DB.Tax.IncomeTaxPct:P}");
            }

            Console.ReadLine();

        }
    }


    //  EMPLOYEES Menu for the employee
    public static class EmpMenu
    {
        public static void Show(User me) {
            if (string.IsNullOrEmpty(me.EmployeeId)){ Console.WriteLine("Error: No employee linked."); return; }
            while (true) {
                Console.Clear();
                Console.WriteLine("\n+ ------------------------------------------------------------------------- +");
                Console.WriteLine("\n+ ------------------------------- EMP-P ----------------------------------- +");
                Console.WriteLine("\n+ ------------------------------------------------------------------------- +");
                Console.WriteLine("\n[Employee Console] 1: Profile | 2: Payslips | 3: RequestLeave | 4: MyLeaves | 0: Logout");
                switch (Inp.I("Choice",0,4)) {
                    case 1: Profile(me.EmployeeId); break;
                    case 2: Payslips(me.EmployeeId); break;
                    case 3: RequestLeave(me); break;
                    case 4: MyLeaves(me.EmployeeId); break;
                    default: return;
                }
            }
        }

        // Profile management for employee
        static void Profile(string id) {
            var e = DataStore.DB.Employees.FirstOrDefault(x=>x.EmployeeId==id);
            if (e == null){ Console.WriteLine("Not found."); return; }
            Console.WriteLine($"{e.EmployeeId} | {e.Name} | {e.Position} | {e.Department} | Base = {e.BaseSalary:C} | Hourly = {e.HourlyRate:C} | Leave = {e.LeaveBalance}");

            Console.ReadLine();

        }

        //  Payslips console for employee to view
        static void Payslips(string id) {
            var list=DataStore.DB.Payrolls.Where(p=>p.EmployeeId==id).OrderByDescending(p=>p.Period).ToList();
            if (!list.Any()){ Console.WriteLine("None."); return; }
            foreach (var p in list) Console.WriteLine($"{p.Period} | Net = {p.NetPay:C} | (Gross = {p.Gross:C} | Tax = {p.Tax:C} | Benefits = {p.Benefits:C})");

            Console.ReadLine();

        }

        //  RequestLeave console for employee to interact
        static void RequestLeave(User me) {
            var type=(LeaveType)Inp.I("Type (0=Annual 1=Sick 2=Unpaid)",0,2);
            var s = Inp.T("Start Date: "); 
            var e = Inp.T("End Date: "); 
            if (e < s){ Console.WriteLine("End after Start."); return; }
            
            var days = (decimal)(e-s).TotalDays+1;
            var emp = DataStore.DB.Employees.FirstOrDefault(x=>x.EmployeeId==me.EmployeeId);
            
            if (emp==null){ Console.WriteLine("Emp not found."); return; }
            if (type != LeaveType.Unpaid && days>emp.LeaveBalance){ Console.WriteLine("Insufficient leave."); return; }
            DataStore.DB.Leaves.Add(new LeaveRequest{ EmployeeId=me.EmployeeId, Type=type, Start=s, End=e, DaysRequested=days, Notes=Inp.S("Notes",false) });
            DataStore.Save(); 
            Console.WriteLine("Leave requested.");
            Console.ReadLine();

        }
        static void MyLeaves(string id) {
            var ls = DataStore.DB.Leaves.Where(l=>l.EmployeeId==id).OrderByDescending(l=>l.Start).ToList();
            if (!ls.Any()){ Console.WriteLine("None."); return; }
            foreach (var l in ls) Console.WriteLine($"{l.RequestId} | {l.Type} {l.Start:yyyy-MM-dd}..{l.End:yyyy-MM-dd} Days={l.DaysRequested} | {l.Status}");
            Console.ReadLine();

        }
    }

    // ===== Program =====
    public class Program
    {
        public static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            DataStore.LoadOrInit();

            while (true) {
                var u = Auth.Login(); 
                if (u==null) continue;
                
                if (u.Role == Role.Admin) AdminMenu.Show(u);
                else if (u.Role == Role.HR) HRMenu.Show(u);
                else EmpMenu.Show(u);
            }
        }
    }
}

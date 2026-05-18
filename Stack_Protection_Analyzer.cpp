#include <iostream>
#include <fstream>
#include <vector>
#include <windows.h>
#include <string>

using namespace std;

// 1. كلاس إدارة الملفات (Encapsulation)
class FileHandler {
private:
    string filePath;
    vector<char> fileBuffer;

public:
    // Constructor
    FileHandler(string path) {
        filePath = path;
    }

    // دالة لقراءة الملف كبيانات ثنائية (Binary)
    bool readFile() {
        // فتح الملف في وضع القراءة الثنائية وفي نهاية الملف لمعرفة حجمه
        ifstream file(filePath, ios::binary | ios::ate);

        if (!file.is_open()) {
            cout << "[-] Error: Cannot open the file: " << filePath << endl;
            return false;
        }

        // تحديد حجم الملف وحجز مساحة في المصفوفة
        streamsize size = file.tellg();
        file.seekg(0, ios::beg);

        fileBuffer.resize(size);

        // قراءة محتوى الملف بالكامل
        if (file.read(fileBuffer.data(), size)) {
            cout << "[+] File loaded successfully. Size: " << size << " bytes." << endl;
            return true;
        }

        return false;
    }

    // دوال للوصول إلى البيانات الخاصة (Getters)
    const vector<char>& getBuffer() const { return fileBuffer; }
    string getFilePath() const { return filePath; }
};

// 2. الواجهة الأساسية للمحلل (Abstract Class / Interface)
class IAnalyzer {
public:
    // دالة افتراضية خالصة (Pure Virtual Function)
    virtual bool analyze(const vector<char>& fileBuffer) = 0;

    // دالة لطباعة نوع المحلل
    virtual string getAnalyzerName() = 0;

    // Virtual Destructor مهم جداً عند استخدام الوراثة
    virtual ~IAnalyzer() {}
};

// 3. محلل ملفات لينكس (Inheritance & Polymorphism)
class ELFAnalyzer : public IAnalyzer {
public:
    bool analyze(const vector<char>& fileBuffer) override {
        // هنا سنكتب لاحقاً خوارزمية البحث عن __stack_chk_fail
        cout << "[*] Analyzing ELF (Linux) file..." << endl;

        // قيمة افتراضية مؤقتة
        return false;
    }

    string getAnalyzerName() override {
        return "ELF (Linux) Stack Protection Analyzer";
    }
};

// 4. محلل ملفات ويندوز الحقيقي (PE Analyzer)
class PEAnalyzer : public IAnalyzer {
public:
    bool analyze(const vector<char>& fileBuffer) override {
        cout << "[*] Analyzing PE (Windows) file structure..." << endl;

        // التأكد من أن الملف كبير بما يكفي ليحتوي على الهيكل الأساسي
        if (fileBuffer.size() < sizeof(IMAGE_DOS_HEADER)) {
            cout << "[-] Error: File is too small to be a PE file." << endl;
            return false;
        }

        // 1. قراءة الـ DOS Header للتأكد من بصمة الملف (MZ)
        const IMAGE_DOS_HEADER* dosHeader = reinterpret_cast<const IMAGE_DOS_HEADER*>(fileBuffer.data());
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) {
            cout << "[-] Not a valid Windows executable (Missing MZ signature)." << endl;
            return false;
        }

        // 2. قراءة الـ NT Headers للتأكد من بصمة (PE)
        const IMAGE_NT_HEADERS* ntHeaders = reinterpret_cast<const IMAGE_NT_HEADERS*>(fileBuffer.data() + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) {
            cout << "[-] Not a valid Windows executable (Missing PE signature)." << endl;
            return false;
        }

        // 3. البحث عن قسم (Load Config Directory) الذي يحتوي على الـ Security Cookie لحماية المكدس
        DWORD loadConfigRVA = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
        DWORD loadConfigSize = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;

        // إذا كان هذا القسم موجوداً وله حجم، فهذا يعني أن المترجم أضاف إعدادات حماية متقدمة (مثل Stack Canaries /GS)
        if (loadConfigRVA != 0 && loadConfigSize != 0) {
            return true; // الملف محمي
        }

        return false; // الملف غير محمي
    }

    string getAnalyzerName() override {
        return "PE (Windows) Stack Protection Analyzer";
    }
};

// 5. كلاس توليد التقارير
class ReportGenerator {
public:
    // دالة ثابتة (Static) لسهولة استدعائها بدون إنشاء كائن
    static void printReport(string filePath, string analyzerName, bool isProtected) {
        cout << "\n=========================================" << endl;
        cout << "           ANALYSIS REPORT               " << endl;
        cout << "=========================================" << endl;
        cout << "Target File : " << filePath << endl;
        cout << "Analyzer    : " << analyzerName << endl;
        cout << "Status      : ";

        if (isProtected) {
            cout << "PROTECTED (Stack Canary Found)" << endl;
        }
        else {
            cout << "VULNERABLE (No Stack Protection)" << endl;
        }
        cout << "=========================================\n" << endl;
    }
};


int main() {
    cout << "=== Stack Protection Analyzer ===" << endl;
    cout << "Created by: Mohammad Alsulibi\n" << endl;

    string targetFile;
    cout << "Enter the path of the file to analyze (e.g., C:\\Windows\\notepad.exe): ";
    getline(cin, targetFile); // قراءة مسار الملف من المستخدم

    // 1. استخدام كلاس الملفات لقراءة الملف
    FileHandler fileHandler(targetFile);

    // إذا فشل في قراءة الملف، نوقف البرنامج
    if (!fileHandler.readFile()) {
        cout << "\n[!] Please check the file path and try again." << endl;
        return 1;
    }

    // 2. إنشاء كائن المحلل 
    // (سنفترض مبدئياً أننا نحلل ملف ويندوز PE للتجربة)
    // لاحظ كيف نستخدم واجهة IAnalyzer لتشغيل PEAnalyzer (هذا هو تعدد الأشكال OOP)
    IAnalyzer* analyzer = new PEAnalyzer();

    // 3. تنفيذ عملية التحليل على البيانات التي قرأناها
    bool isProtected = analyzer->analyze(fileHandler.getBuffer());

    // 4. إرسال النتائج لكلاس التقارير لطباعتها
    ReportGenerator::printReport(fileHandler.getFilePath(), analyzer->getAnalyzerName(), isProtected);

    // تنظيف الذاكرة بعد الانتهاء
    delete analyzer;

    cout << "Press Enter to exit...";
    cin.get(); // إبقاء الشاشة السوداء مفتوحة حتى تضغط Enter
    return 0;
}
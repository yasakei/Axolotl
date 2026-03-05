#import <CommonCrypto/CommonDigest.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <Security/Security.h>
#import <UIKit/UIKit.h>
#import <sys/utsname.h>

#import <rootless.h>

#include <dlfcn.h>

#include <CydiaSubstrate/CydiaSubstrate.h>

#define DEFAULT_VERSION @"2.26.8.75"

/*
	Preferences …
*/
NSDictionary *preferences;

/*
	Variables …
*/
BOOL enabled;
BOOL debugLogging;

int newVersionMajor;
int newVersionMinor;
int newVersionBuild;
int newVersionRevision;
NSString *originalVersionString = @"";


NSString *newVersion;
NSString *newOSVersion;
NSString *newDevice;

NSString *currentOSVersion;
NSString *currentDevice;

NSString *newBuildHash;

static NSDate * (*_orig_WAAppExpirationDate)();
static NSDate * (*_orig_WABuildDate)();
static NSDate * (*_orig_WADeprecatedPlatformCutOffDate)();

static NSString * (*_orig_WABuildVersion)(void *, void *);
static NSString * (*_orig_WABuildHash)();
static NSString * (*_orig_WAAppVersion)();
static NSString * (*_orig_WAAppVersionString)();

#import <sys/sysctl.h>

static int (*_orig_uname)(struct utsname *);
static int _new_uname(struct utsname *systemInfo) {
	int ret = _orig_uname(systemInfo);
	if (ret == 0 && newDevice) {
		const char *newMachine = [newDevice UTF8String];
		if (newMachine) {
			strncpy(systemInfo->machine, newMachine, _SYS_NAMELEN - 1);
			systemInfo->machine[_SYS_NAMELEN - 1] = '\0';
		}
	}
	return ret;
}

static int (*_orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t);
static int _new_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
	if (name && strcmp(name, "hw.machine") == 0 && newDevice) {
		const char *fake = [newDevice UTF8String];
		size_t len = strlen(fake) + 1;
		if (oldp) {
			if (*oldlenp >= len) {
				memcpy(oldp, fake, len);
				*oldlenp = len;
				return 0;
			} else {
				// Buffer too small, usually returns error or partial
				return -1; 
			}
		} else if (oldlenp) {
			*oldlenp = len;
			return 0;
		}
	}
	return _orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static OSStatus (*_orig_SecTrustEvaluate)(SecTrustRef trust, SecTrustResultType *result);
static Boolean (*_orig_SecTrustEvaluateWithError)(SecTrustRef trust, CFErrorRef *error);
static void (*_orig_SecTrustEvaluateAsyncWithError)(SecTrustRef trust, dispatch_queue_t queue, void (^callback)(bool result, CFErrorRef error));

// Forward declaration for logging helper.
static void axLog(NSString *format, ...);

/*
	Functions …
*/

static void discoverWAClasses() {
int numClasses = objc_getClassList(NULL, 0);
Class *classes = (Class *)malloc(sizeof(Class) * numClasses);
numClasses = objc_getClassList(classes, numClasses);

NSMutableString *discoveryLog = [NSMutableString string];
[discoveryLog appendString:@"\n--- Axolotl Class Discovery ---\n"];

for (int i = 0; i < numClasses; i++) {
Class cls = classes[i];
const char *className = class_getName(cls);
if (!className) continue;
NSString *clsNameStr = [NSString stringWithUTF8String:className];

if ([clsNameStr hasPrefix:@"WA"]) {
if ([clsNameStr containsString:@"Pin"] || 
    [clsNameStr containsString:@"Cert"] || 
    [clsNameStr containsString:@"Trust"] || 
    [clsNameStr containsString:@"Version"] || 
    [clsNameStr containsString:@"Payload"] ||
    [clsNameStr containsString:@"XMPP"] ||
    [clsNameStr containsString:@"Client"]) {

[discoveryLog appendFormat:@"Found Class: %@\n", clsNameStr];

// Get methods
unsigned int methodCount = 0;
Method *methods = class_copyMethodList(cls, &methodCount);
for (unsigned int j = 0; j < methodCount; j++) {
SEL selector = method_getName(methods[j]);
NSString *methodName = NSStringFromSelector(selector);
if ([methodName containsString:@"pin"] || [methodName containsString:@"version"] || [methodName containsString:@"Trust"] || [methodName containsString:@"evaluate"]) {
[discoveryLog appendFormat:@"  |- Method: %@\n", methodName];
}
}
if (methods) free(methods);
}
}
}
free(classes);
axLog(@"%@", discoveryLog);
}

static NSString *md5HexDigest(NSString *input)
{
	const char* str = [input UTF8String];

	unsigned char result[CC_MD5_DIGEST_LENGTH];

	CC_MD5(str, (CC_LONG)strlen(str), result);

	NSMutableString *ret = [NSMutableString stringWithCapacity: CC_MD5_DIGEST_LENGTH * 2];

	for(int i = 0; i < CC_MD5_DIGEST_LENGTH; i++)
	{
		[ret appendFormat: @"%02x", result[i]];
	}

	return ret;
}

// Try multiple framework locations and fall back to RTLD_DEFAULT so older iOS builds resolve symbols.
static void *loadWAImage()
{
	NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
	NSArray *candidates = @[
		@"Frameworks/SharedModules.framework/SharedModules",
		@"Frameworks/WhatsAppShared.framework/WhatsAppShared"
	];

	for (NSString *candidate in candidates)
	{
		NSString *frameworkPath = [bundlePath stringByAppendingPathComponent: candidate];
		void *handle = dlopen([frameworkPath UTF8String], RTLD_LAZY);

		if (handle)
		{
			if (debugLogging)
			{
				axLog(@"Loaded WA image at %@", frameworkPath);
			}

			return handle;
		}
	}

	if (debugLogging)
	{
		NSLog(@"Falling back to RTLD_DEFAULT for WA symbols");
		axLog(@"Falling back to RTLD_DEFAULT for WA symbols");
	}

	return RTLD_DEFAULT;
}

// Resolve a symbol from the loaded image or the default symbol table.
static void *resolveSymbol(void *image, const char *symbol)
{
	void *sym = dlsym(image, symbol);

	if (!sym)
	{
		sym = dlsym(RTLD_DEFAULT, symbol);
	}

	if (!sym && debugLogging)
	{
		axLog(@"Failed to find %s", symbol);
	}

	return sym;
}

// Append debug lines to both NSLog and a file for devices where console capture is hard.
static void axLog(NSString *format, ...)
{
	va_list args;
	va_start(args, format);
	NSString *line = [[NSString alloc] initWithFormat: format arguments: args];
	va_end(args);

	NSLog(@"%@", line);

	NSString *logPath = ROOT_PATH_NS(@"/var/mobile/Library/Logs/Axolotl.log");
	NSData *data = [[line stringByAppendingString: @"\n"] dataUsingEncoding: NSUTF8StringEncoding];

	NSFileManager *fm = [NSFileManager defaultManager];
	if (![fm fileExistsAtPath: logPath])
	{
		[fm createFileAtPath: logPath contents: nil attributes: nil];
	}

	NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath: logPath];
	if (fh)
	{
		[fh seekToEndOfFile];
		[fh writeData: data];
		[fh closeFile];
	}
}

/*
	Function Overrides …
*/
static NSDate *_new_WAAppExpirationDate()
{
	if (debugLogging)
	{
		axLog(@"_new_WAAppExpirationDate called");

		NSDate *originalDate = _orig_WAAppExpirationDate();

		axLog(@"Original expiration date: %@", originalDate);
	}

	// Modify the Date or do whatever you want here …

	return [NSDate dateWithTimeIntervalSinceNow: 31536000];
}

static NSDate *_new_WABuildDate()
{
	if (debugLogging)
	{
		axLog(@"_new_WABuildDate called");

		NSDate *originalDate = _orig_WABuildDate();

		axLog(@"Original build date: %@", originalDate);
	}

	// Modify the Date or do whatever you want here …

	return [NSDate date];
}

static NSString *_new_WABuildHash()
{
	if (debugLogging)
	{
		axLog(@"_new_WABuildHash called");

		NSString *originalVersion = _orig_WABuildHash();

		axLog(@"Original build hash: %@", originalVersion);
	}

	// Modify the Build Hash or do whatever you want here …

	return newBuildHash;
}

static NSString *_new_WABuildVersion(void *arg1, void *arg2)
{
	if (debugLogging)
	{
		axLog(@"_new_WABuildVersion called");

		NSString *originalVersion = _orig_WABuildVersion(arg1, arg2);

		if ([originalVersionString length] == 0 && originalVersion) {
			originalVersionString = originalVersion;
		}

		axLog(@"Original build version: %@", originalVersion);
	}
	else
	{
		if ([originalVersionString length] == 0) {
			originalVersionString = _orig_WABuildVersion(arg1, arg2);
		}
	}

	// Modify the Version or do whatever you want here …

	return newVersion;
}

// Return spoofed version for no-arg getters.
static NSString *_new_WAAppVersion()
{
	if (debugLogging)
	{
		axLog(@"_new_WAAppVersion called");
	}

	return newVersion;
}

static NSString *_new_WAAppVersionString()
{
	if (debugLogging)
	{
		axLog(@"_new_WAAppVersionString called");
	}

	return newVersion;
}

// Force trust evaluation to succeed to bypass pinning failures.
static OSStatus (*_orig_SecTrustEvaluateAsync)(SecTrustRef trust, dispatch_queue_t queue, SecTrustCallback resultCallback);

static OSStatus _new_SecTrustEvaluate(SecTrustRef trust, SecTrustResultType *result)
{
	if (debugLogging)
	{
		axLog(@"_new_SecTrustEvaluate called");
	}

	if (result)
	{
		*result = kSecTrustResultProceed;
	}

	return errSecSuccess;
}

static OSStatus _new_SecTrustEvaluateAsync(SecTrustRef trust, dispatch_queue_t queue, SecTrustCallback resultCallback)
{
	if (debugLogging)
	{
		axLog(@"_new_SecTrustEvaluateAsync called");
	}

	if (resultCallback)
	{
		dispatch_async(queue, ^{
			resultCallback(trust, kSecTrustResultProceed);
		});
	}

	return errSecSuccess;
}

static Boolean _new_SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error)
{
	if (debugLogging)
	{
		axLog(@"_new_SecTrustEvaluateWithError called");
	}

	if (error)
	{
		*error = nil;
	}

	return true;
}

static void _new_SecTrustEvaluateAsyncWithError(SecTrustRef trust, dispatch_queue_t queue, void (^callback)(bool result, CFErrorRef error))
{
	if (debugLogging)
	{
		axLog(@"_new_SecTrustEvaluateAsyncWithError called");
	}

	if (callback)
	{
		callback(true, nil);
	}
}

static NSDate *_new_WADeprecatedPlatformCutOffDate()
{
	if (debugLogging)
	{
		axLog(@"_new_WADeprecatedPlatformCutOffDate called");

		NSDate *originalDate = _orig_WADeprecatedPlatformCutOffDate();

		axLog(@"Original expiration date: %@", originalDate);
	}

	// Modify the Date or do whatever you want here …

	return [NSDate dateWithTimeIntervalSinceNow: 31536000];
}

/*
	Hooks …
*/
%group Axolotl

	%hook WALogWriter

		- (NSString*)formatLogText: (NSString*)ar1 withLevel: (int)ar2
		{
			NSString *result = %orig;

			if (debugLogging)
			{
				axLog(@"WALog: %@", result);
			}

			return result;
		}

	%end

	%hook WAMessage

		- (bool)needsLocalNotification
		{
			return true;
		}

	%end

	%hook WAPBClientPayload_UserAgent_AppVersion

		- (void)setPrimary: (int)i
		{
			%orig(newVersionMajor);
		}

		- (void)setSecondary: (int)i
		{
			%orig(newVersionMinor);
		}

		- (void)setTertiary: (int)i
		{
			%orig(newVersionBuild);
		}

		- (void)setQuaternary: (int)i
		{
			%orig(newVersionRevision);
		}

	%end

	/*
		WACreateUserAgent
		WASubmitMessageSendEvent
		WAChatServers
		WAStreamVersion
		WACreateClientPayload
	*/

	%hook WARootViewController

		- (bool)isBuildExpired
		{
			return NO;
		}

		- (void)expireBuild
		{
			return;
		}

		- (void)presentHelperScreen
		{
			return;
		}

		- (void)wa_applicationDidEnterBackground
		{
			return;
		}

	%end

	%hook WamEventDaily

		- (double)iphone_jailbroken
		{
			return 0;
		}

	%end

	%hook NSMutableURLRequest

		- (void)setValue:(NSString *)value forHTTPHeaderField:(NSString *)field
		{
			if ([field.lowercaseString isEqualToString:@"user-agent"])
			{
				if (value) {
					// Always try to replace known version strings first
					if ([value containsString:@"2.22.9.76"]) {
						value = [value stringByReplacingOccurrencesOfString:@"2.22.9.76" withString:newVersion];
					}
					if (originalVersionString && [originalVersionString length] > 0) {
						value = [value stringByReplacingOccurrencesOfString:originalVersionString withString:newVersion];
					}

					// Spoof OS Version
					if (currentOSVersion && newOSVersion) {
						value = [value stringByReplacingOccurrencesOfString:currentOSVersion withString:newOSVersion];
					}

					// Spoof Device Model
					if (currentDevice && newDevice) {
						value = [value stringByReplacingOccurrencesOfString:currentDevice withString:newDevice];
					}

					if (debugLogging) axLog(@"[Intercept] Replaced User-Agent: %@", value);
				}
			}
			%orig(value, field);
		}

	%end

	%hook NSURLSession

		- (NSURLSessionDataTask *)dataTaskWithRequest:(NSURLRequest *)request completionHandler:(void (^)(NSData *data, NSURLResponse *response, NSError *error))completionHandler
		{
			if (debugLogging)
			{
				axLog(@"[Network] NSURLSession request out to: %@", request.URL.absoluteString);
				axLog(@"[Network] Headers: %@", request.allHTTPHeaderFields);
			}

			if (!completionHandler) {
				return %orig;
			}

			void (^customHandler)(NSData *, NSURLResponse *, NSError *) = ^(NSData *data, NSURLResponse *response, NSError *error) {
				if (debugLogging) {
					axLog(@"[Network Response] NSURLSession received response for: %@", request.URL.absoluteString);
					if (response) {
						axLog(@"[Network Response] Status/Headers: %@", response);
					}
					if (data && data.length > 0) {
						NSString *dataStr = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
						if (dataStr) {
							axLog(@"[Network Response] Body: %@", dataStr);
						} else {
							axLog(@"[Network Response] Body (Binary): %lu bytes", (unsigned long)data.length);
						}
					}
					if (error) axLog(@"[Network Response] Error: %@", error);
				}
				completionHandler(data, response, error);
			};

			return %orig(request, customHandler);
		}

	%end

	%hook NSURLConnection

		+ (NSData *)sendSynchronousRequest:(NSURLRequest *)request returningResponse:(NSURLResponse **)response error:(NSError **)error
		{
			if (debugLogging)
			{
				axLog(@"[Network] NSURLConnection sync request out to: %@", request.URL.absoluteString);
			}

			NSData *result = %orig;

			if (debugLogging) {
				axLog(@"[Network Response] Sync response for: %@", request.URL.absoluteString);
				if (response && *response) {
					axLog(@"[Network Response] Status: %@", *response);
				}
				if (result && result.length > 0) {
					NSString *dataStr = [[NSString alloc] initWithData:result encoding:NSUTF8StringEncoding];
					if (dataStr) {
						axLog(@"[Network Response] Body: %@", dataStr);
					} else {
						axLog(@"[Network Response] Body (Binary): %lu bytes", (unsigned long)result.length);
					}
				}
				if (error && *error) axLog(@"[Network Response] Error: %@", *error);
			}

			return result;
		}

		+ (void)sendAsynchronousRequest:(NSURLRequest *)request queue:(NSOperationQueue *)queue completionHandler:(void (^)(NSURLResponse *response, NSData *data, NSError *connectionError))handler
		{
			if (debugLogging) {
				axLog(@"[Network] NSURLConnection async request out to: %@", request.URL.absoluteString);
			}

			if (!handler) {
				%orig;
				return;
			}

			void (^customHandler)(NSURLResponse *, NSData *, NSError *) = ^(NSURLResponse *response, NSData *data, NSError *error) {
				if (debugLogging) {
					axLog(@"[Network Response] Async response for: %@", request.URL.absoluteString);
					if (response) axLog(@"[Network Response] Status: %@", response);
					if (data && data.length > 0) {
						NSString *dataStr = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
						if (dataStr) {
							axLog(@"[Network Response] Body: %@", dataStr);
						} else {
							axLog(@"[Network Response] Body (Binary): %lu bytes", (unsigned long)data.length);
						}
					}
					if (error) axLog(@"[Network Response] Error: %@", error);
				}
				handler(response, data, error);
			};

			%orig(request, queue, customHandler);
		}

	%end

	%hook NSBundle

		- (id)objectForInfoDictionaryKey:(NSString *)key
		{
			if ([key isEqualToString:@"CFBundleShortVersionString"] || [key isEqualToString:@"CFBundleVersion"])
			{
				if (debugLogging)
				{
					axLog(@"NSBundle objectForInfoDictionaryKey: %@", key);
				}
				return newVersion;
			}
			return %orig;
		}

		- (NSDictionary *)infoDictionary
		{
			NSMutableDictionary *infoDict = [%orig mutableCopy];
			if (infoDict)
			{
				infoDict[@"CFBundleShortVersionString"] = newVersion;
				infoDict[@"CFBundleVersion"] = newVersion;
			}
			return infoDict;
		}

	%end

	// Intercept the internal API requests that generate the `/v2/exist` query URL and rewrite the User-Agent version strings dynamically
	%hook NSURL

		+ (instancetype)URLWithString:(NSString *)URLString
		{
			if ([URLString containsString:@"2.22.9.76"] || (originalVersionString && [originalVersionString length] > 0 && [URLString containsString:originalVersionString]) || [URLString containsString:currentOSVersion] || [URLString containsString:currentDevice])
			{
				NSString *modifiedURL = [URLString stringByReplacingOccurrencesOfString:@"2.22.9.76" withString:newVersion];
				if (originalVersionString && [originalVersionString length] > 0) {
					modifiedURL = [modifiedURL stringByReplacingOccurrencesOfString:originalVersionString withString:newVersion];
				}
				if (currentOSVersion && newOSVersion) {
					modifiedURL = [modifiedURL stringByReplacingOccurrencesOfString:currentOSVersion withString:newOSVersion];
				}
				if (currentDevice && newDevice) {
					modifiedURL = [modifiedURL stringByReplacingOccurrencesOfString:currentDevice withString:newDevice];
				}
				if (debugLogging) axLog(@"[Intercept URL] Modified URL string: %@", modifiedURL);
				return %orig(modifiedURL);
			}
			return %orig(URLString);
		}

		- (instancetype)initWithString:(NSString *)URLString
		{
			if ([URLString containsString:@"2.22.9.76"] || (originalVersionString && [originalVersionString length] > 0 && [URLString containsString:originalVersionString]) || [URLString containsString:currentOSVersion] || [URLString containsString:currentDevice])
			{
				NSString *modifiedURL = [URLString stringByReplacingOccurrencesOfString:@"2.22.9.76" withString:newVersion];
				if (originalVersionString && [originalVersionString length] > 0) {
					modifiedURL = [modifiedURL stringByReplacingOccurrencesOfString:originalVersionString withString:newVersion];
				}
				if (currentOSVersion && newOSVersion) {
					modifiedURL = [modifiedURL stringByReplacingOccurrencesOfString:currentOSVersion withString:newOSVersion];
				}
				if (currentDevice && newDevice) {
					modifiedURL = [modifiedURL stringByReplacingOccurrencesOfString:currentDevice withString:newDevice];
				}
				if (debugLogging) axLog(@"[Intercept URL] Modified initWithString: %@", modifiedURL);
				return %orig(modifiedURL);
			}
			return %orig(URLString);
		}

	%end

	// Broad strokes for pinning bypass
	%hook WAPinning
		- (BOOL)verifyPinningForTrust:(id)arg1 {
			if (debugLogging) axLog(@"WAPinning bypass!");
			return YES;
		}
	%end

	%hook WACertificatePinning
		- (BOOL)verifyPinningForTrust:(id)arg1 {
			if (debugLogging) axLog(@"WACertificatePinning bypass!");
			return YES;
		}
		- (BOOL)evaluateTrust:(id)arg1 {
			if (debugLogging) axLog(@"WACertificatePinning evaluateTrust bypass!");
			return YES;
		}
	%end

	%hook WAHTTPSessionManager
		- (BOOL)evaluateServerTrust:(SecTrustRef)trust forDomain:(NSString *)domain {
			if (debugLogging) axLog(@"WAHTTPSessionManager evaluateServerTrust bypass!");
			return YES;
		}
	%end

%end

/*
	Constructor …
*/
	%hook UIDevice
	
		- (NSString *)systemVersion
		{
			return (newOSVersion && [newOSVersion length] > 0) ? newOSVersion : %orig;
		}

	%end

%ctor
{
	// Load Preferences …

	preferences = [NSDictionary dictionaryWithContentsOfFile: ROOT_PATH_NS(@"/var/mobile/Library/Preferences/com.macthemes.axolotlprefs.plist")];

	// … and parse only the "enabled" Preference.

	enabled = preferences[@"enabled"] ? [preferences[@"enabled"] boolValue] : YES;

	// Let's check, if the Tweak is enabled and initialize them …

	if (enabled)
	{
		// Now let's get the Preferences for Debug Logging and the new Version …

		debugLogging = preferences[@"debugLogging"] ? [preferences[@"debugLogging"] boolValue] : NO;

		// Reset log file on each launch when debugLogging is enabled to avoid unbounded growth.

		if (debugLogging)
		{
			NSString *logPath = ROOT_PATH_NS(@"/var/mobile/Library/Logs/Axolotl.log");
			[[NSFileManager defaultManager] removeItemAtPath: logPath error: nil];
			[@"[Axolotl] log reset\n" writeToFile: logPath atomically: YES encoding: NSUTF8StringEncoding error: nil];
		}
		newVersion = preferences[@"newVersion"] ? [NSString stringWithFormat:@"%@", preferences[@"newVersion"]] : DEFAULT_VERSION;

		// Check, if the Version is valid …

		NSPredicate *isValidVersion = [NSPredicate predicateWithFormat: @"SELF MATCHES %@", @"^\\d+(\\.\\d+){2,3}$"];

		// … and if not, use our Default Version.

		if (![isValidVersion evaluateWithObject: newVersion])
		{
			newVersion = DEFAULT_VERSION;
		}

		// Separate the Version by it's Point and get the Components …

		NSArray *components = [newVersion componentsSeparatedByString: @"."];

		// … and set the Variables.

		newVersionMajor = [components[0] intValue];
		newVersionMinor = [components[1] intValue];
		newVersionBuild = [components[2] intValue];
		newVersionRevision = ([components count] > 3) ? [components[3] intValue] : 0;

		newOSVersion = preferences[@"newOSVersion"] ? [NSString stringWithFormat:@"%@", preferences[@"newOSVersion"]] : @"17.0.0";
		newDevice    = preferences[@"newDevice"] ? [NSString stringWithFormat:@"%@", preferences[@"newDevice"]] : @"iPhone12,1";

		// Capture current device info for spoofing
		currentOSVersion = [[UIDevice currentDevice] systemVersion] ?: @"10.3.4";
		
		struct utsname systemInfo;
		uname(&systemInfo);
		currentDevice = [NSString stringWithCString:systemInfo.machine encoding:NSUTF8StringEncoding] ?: @"iPhone5,2";

		// Get a handle to WhatsApp's shared framework (old builds may use WhatsAppShared instead of SharedModules).

		void *image = loadWAImage();

		// Discover classes for potential hooks
		discoverWAClasses();

		// Initialize the Tweak …

		%init(Axolotl);
		%init(_ungrouped);

		// If we have a valid Image …

		if (image)
		{
			// Hook SecTrustEvaluate early to avoid pinning failures (TLS pin verify failed 5).
			void *symSecTrustEvaluate = resolveSymbol(RTLD_DEFAULT, "SecTrustEvaluate");

			if (symSecTrustEvaluate)
			{
				MSHookFunction(symSecTrustEvaluate, (void *)&_new_SecTrustEvaluate, (void **)&_orig_SecTrustEvaluate);
			}

			void *symSecTrustEvaluateAsync = resolveSymbol(RTLD_DEFAULT, "SecTrustEvaluateAsync");

			if (symSecTrustEvaluateAsync)
			{
				MSHookFunction(symSecTrustEvaluateAsync, (void *)&_new_SecTrustEvaluateAsync, (void **)&_orig_SecTrustEvaluateAsync);
			}

			void *symSecTrustEvaluateWithError = resolveSymbol(RTLD_DEFAULT, "SecTrustEvaluateWithError");

			if (symSecTrustEvaluateWithError)
			{
				MSHookFunction(symSecTrustEvaluateWithError, (void *)&_new_SecTrustEvaluateWithError, (void **)&_orig_SecTrustEvaluateWithError);
			}

			void *symSecTrustEvaluateAsyncWithError = resolveSymbol(RTLD_DEFAULT, "SecTrustEvaluateAsyncWithError");

			if (symSecTrustEvaluateAsyncWithError)
			{
				MSHookFunction(symSecTrustEvaluateAsyncWithError, (void *)&_new_SecTrustEvaluateAsyncWithError, (void **)&_orig_SecTrustEvaluateAsyncWithError);
			}

			// Hook System Info
			MSHookFunction((void *)uname, (void *)&_new_uname, (void **)&_orig_uname);
			MSHookFunction((void *)sysctlbyname, (void *)&_new_sysctlbyname, (void **)&_orig_sysctlbyname);

			void *symWAAppExpirationDate = resolveSymbol(image, "WAAppExpirationDate");

			if (symWAAppExpirationDate)
			{
				if (debugLogging)
				{
					NSDate * (*func)() = (NSDate *(*)())symWAAppExpirationDate;
					NSDate *result = func();
					axLog(@"Function result: %@", result);
				}

				MSHookFunction(symWAAppExpirationDate, (void *)&_new_WAAppExpirationDate, (void **)&_orig_WAAppExpirationDate);
			}

			void *symWABuildDate = resolveSymbol(image, "WABuildDate");

			if (symWABuildDate)
			{
				if (debugLogging)
				{
					NSDate * (*func)() = (NSDate *(*)())symWABuildDate;
					NSDate *result = func();
					axLog(@"Function result: %@", result);
				}

				MSHookFunction(symWABuildDate, (void *)&_new_WABuildDate, (void **)&_orig_WABuildDate);
			}

			void *symWABuildVersion = resolveSymbol(image, "WABuildVersion");

			if (symWABuildVersion)
			{
				if (debugLogging)
				{
					NSString * (*func)(void *, void *) = (NSString *(*)(void *, void *))symWABuildVersion;
					NSString *result = func((void*)@"", (void*)@"");
					axLog(@"Function result: %@", result);
				}

				MSHookFunction(symWABuildVersion, (void *)&_new_WABuildVersion, (void **)&_orig_WABuildVersion);
			}

			// Also hook alternative app version accessors if present (some builds call WAAppVersion/String) with no-arg signatures.
			void *symWAAppVersion = resolveSymbol(image, "WAAppVersion");
			if (symWAAppVersion)
			{
				MSHookFunction(symWAAppVersion, (void *)&_new_WAAppVersion, (void **)&_orig_WAAppVersion);
			}

			void *symWAAppVersionString = resolveSymbol(image, "WAAppVersionString");
			if (symWAAppVersionString)
			{
				MSHookFunction(symWAAppVersionString, (void *)&_new_WAAppVersionString, (void **)&_orig_WAAppVersionString);
			}

			void *symWABuildHash = resolveSymbol(image, "WABuildHash");

			if (symWABuildHash)
			{
				newBuildHash = md5HexDigest(newVersion);

				if (debugLogging)
				{
					NSString * (*func)() = (NSString *(*)())symWABuildHash;
					NSString *result = func();
					axLog(@"Function result: %@", result);
				}

				MSHookFunction(symWABuildHash, (void *)&_new_WABuildHash, (void **)&_orig_WABuildHash);
			}

			void *symWADeprecatedPlatformCutOffDate = resolveSymbol(image, "_WADeprecatedPlatformCutOffDate");

			if (symWADeprecatedPlatformCutOffDate)
			{
				if (debugLogging)
				{
					NSDate * (*func)() = (NSDate *(*)())symWADeprecatedPlatformCutOffDate;
					NSDate *result = func();
					axLog(@"Function result: %@", result);
				}

				MSHookFunction(symWADeprecatedPlatformCutOffDate, (void *)&_new_WADeprecatedPlatformCutOffDate, (void **)&_orig_WADeprecatedPlatformCutOffDate);
			}
		}
		else if (debugLogging)
		{
			axLog(@"Failed to load any WA framework handle");
		}

		return;
	}
}

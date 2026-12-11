package com.cyberguard.ai.service;
import com.cyberguard.ai.model.ScanResult;
import java.net.*;import java.nio.file.*;import java.security.*;import java.io.*;import java.time.Instant;import java.util.*;import java.util.regex.*;
/** Stateless and therefore thread-safe: one instance can be shared by all worker threads. */
public class ThreatAnalysisService {
 private static final Pattern IPV4=Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
 private static final Pattern BRAND=Pattern.compile("paypal|microsoft|apple|google|bank");
 private static final Pattern ACCOUNT_WORD=Pattern.compile("verify|secure|account|login");
 private static final Pattern MSG_URL=Pattern.compile("https?://[^\\s]+",Pattern.CASE_INSENSITIVE);
 private static final Pattern SECRET_WORD=Pattern.compile("\\b(password|otp|pin|verification code)\\b",Pattern.CASE_INSENSITIVE);
 private static final Pattern SEND_WORD=Pattern.compile("send|share|provide|reply",Pattern.CASE_INSENSITIVE);
 private static final Pattern DOUBLE_EXT=Pattern.compile(".*\\.(pdf|docx|xlsx|jpg|png)\\.(exe|js|bat|scr)");
 private static final List<String> URL_FLAGS=List.of("verify","login","secure","account","password","update","confirm","wallet","bank","token");
 private static final List<String> MSG_FLAGS=List.of("urgent","suspended","verify your account","password","otp","gift card","wire transfer","prize","winner","click here","limited time","account will be closed");
 public ScanResult scanUrl(String value){
  String s=clean(value); int score=0; List<String> why=new ArrayList<>();
  if (s.isBlank()) return notVerified("URL", s, "Empty URL cannot be verified.");
  try { URI u=URI.create(s.contains("://")?s:"http://"+s); String host=Objects.toString(u.getHost(),"").toLowerCase(Locale.ROOT);
   String scheme = Objects.toString(u.getScheme(), "").toLowerCase(Locale.ROOT);
   if (host.isBlank() || !(scheme.equals("http") || scheme.equals("https")))
    return notVerified("URL", s, "Malformed URL or unsupported protocol; the item was not verified.");
   if(!"https".equalsIgnoreCase(scheme)){score+=12;why.add("Connection does not use HTTPS");}
   if(IPV4.matcher(host).matches()){score+=35;why.add("URL uses an IP address");}
   if(host.contains("@")||s.contains("@")){score+=25;why.add("URL contains an @ sign");}
   if(host.startsWith("xn--")||host.contains(".xn--")){score+=20;why.add("Punycode domain may disguise identity");}
   if(host.split("\\.").length>4){score+=18;why.add("Unusually deep subdomain");}
   if(BRAND.matcher(host).find() && ACCOUNT_WORD.matcher(host).find()){score+=28;why.add("Brand-like wording combined with account terms");}
   if(host.endsWith(".tk")||host.endsWith(".top")||host.endsWith(".xyz")||host.endsWith(".click")){score+=12;why.add("Domain uses a frequently abused TLD");}
   for(String f:URL_FLAGS)if(s.toLowerCase(Locale.ROOT).contains(f)){score+=4;why.add("Sensitive URL keyword: "+f);}
   if(s.length()>120){score+=10;why.add("Unusually long URL");}
   if(u.getRawQuery()!=null&&u.getRawQuery().split("&").length>5){score+=8;why.add("Many query parameters");}
  } catch(Exception e){return notVerified("URL", s, "URL could not be parsed safely; the item was not verified.");}
  score=RiskScorer.cap(score); return result("URL",s,score,why,null);
 }
 public ScanResult scanMessage(String text){
  String s=clean(text); if (s.isBlank()) return notVerified("MESSAGE", s, "Empty message cannot be verified.");
  String lower=s.toLowerCase(Locale.ROOT);int score=0;List<String> why=new ArrayList<>();
  for(String f:MSG_FLAGS)if(lower.contains(f)){score+=12;why.add("Suspicious message phrase: "+f);}
  Matcher m=MSG_URL.matcher(s);
  while(m.find()){ScanResult u=scanUrl(m.group());if(u.score()>=35){score+=15;why.add("Embedded risky URL: "+m.group());}}
  if(SECRET_WORD.matcher(s).find()&&SEND_WORD.matcher(s).find()){score+=20;why.add("Requests confidential authentication information");}
  score=RiskScorer.cap(score);return result("MESSAGE",s,score,why,null);
 }
 public ScanResult scanFile(Path path) throws Exception {
  if(path==null||!Files.isRegularFile(path))throw new IOException("File not found");
  long size=Files.size(path); if(size>25L*1024*1024)throw new IOException("File exceeds 25 MB inspection limit");
  byte[] b=Files.readAllBytes(path);String name=path.getFileName().toString().toLowerCase(Locale.ROOT);int score=0;List<String> why=new ArrayList<>();
  String ext=name.contains(".")?name.substring(name.lastIndexOf('.')):"";
  if(List.of(".exe",".dll",".bat",".cmd",".ps1",".vbs",".js",".msi",".scr",".hta",".docm",".xlsm").contains(ext)){score+=35;why.add("Executable or macro-enabled file extension");}
  if(DOUBLE_EXT.matcher(name).matches()){score+=35;why.add("Double extension may disguise file type");}
  if(b.length>=2&&b[0]=='M'&&b[1]=='Z'){score+=25;why.add("Windows executable MZ signature detected");}
  if(b.length>=4&&b[0]==0x7f&&b[1]=='E'&&b[2]=='L'&&b[3]=='F'){score+=25;why.add("ELF executable signature detected");}
  String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));
  score=RiskScorer.cap(score);return result("FILE",path.toString()+" ("+size+" bytes)",score,why,sha);
 }
 private ScanResult notVerified(String type,String input,String reason){return new ScanResult(type,input,55,"NOT VERIFIED",reason,null,Instant.now());}
 private ScanResult result(String type,String input,int score,List<String> why,String sha){String summary=why.isEmpty()?"No configured high-risk indicators were found.":String.join("; ",why);return new ScanResult(type,input,score,RiskScorer.classify(score),summary,sha,Instant.now());}
 private String clean(String s){return s==null?"":s.trim();}
}

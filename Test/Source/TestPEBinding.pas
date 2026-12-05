unit TestPEBinding;

(*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *)

interface

uses
  TestFramework;

type
  TTestPEBinding = class(TTestCase)
  private
    procedure CheckBinding(PE32Plus, TightHeaders: Boolean; FileAlignment: Integer = 512;
      const RebindPath: string = 'fixture.pdb'; ReverseSections: Boolean = False; BSS: Boolean = False);
  published
    procedure PE32ExpandsHeaders;
    procedure PE64ExpandsHeaders;
    procedure PE32KeepsSpareHeaders;
    procedure PE64KeepsSpareHeaders;
    procedure PE32LongerPdbPath;
    procedure PE64LongerPdbPath;
    procedure PE32ShorterPdbPath;
    procedure PE64ShorterPdbPath;
    procedure PE32FileAlignment;
    procedure PE64FileAlignment;
    procedure PE32ReorderedSections;
    procedure PE64ReorderedSections;
    procedure PE32ZeroRawSection;
    procedure PE64ZeroRawSection;
  end;

implementation

uses
  System.Classes,
  System.SysUtils,
  System.IOUtils,
  Winapi.Windows,
  debug.info.pdb.bind,
  debug.info.pdb,
  debug.info.codeview;

procedure TTestPEBinding.CheckBinding(PE32Plus, TightHeaders: Boolean; FileAlignment: Integer;
  const RebindPath: string; ReverseSections, BSS: Boolean);
const
  SectionAlignment = 4096;
  OverlaySize = 150000;
begin
  var SectionCount := 2;
  if (TightHeaders) then
    SectionCount := 3;
  var FirstRVA := SectionAlignment;
  if (2*FileAlignment > FirstRVA) then
    FirstRVA := 2*FileAlignment;
  var OptionalSize := SizeOf(TImageOptionalHeader32);
  if (PE32Plus) then
    OptionalSize := SizeOf(TImageOptionalHeader64);
  var TableOffset := $80 + SizeOf(DWORD) + SizeOf(TImageFileHeader) + OptionalSize;
  if (TightHeaders) then
    SectionCount := (FileAlignment-TableOffset) div SizeOf(TImageSectionHeader);
  var FirstRaw := FileAlignment;
  if (BSS) then
    FirstRaw := 2*FileAlignment;
  var OverlayOffset := FileAlignment * (SectionCount+1);
  var Original: TBytes;
  SetLength(Original, OverlayOffset + OverlaySize);
  for var i := FileAlignment to High(Original) do
    Original[i] := Byte(i mod 251);

  var Dos := Default(TImageDosHeader);
  Dos.e_magic := IMAGE_DOS_SIGNATURE;
  Dos._lfanew := $80;
  Move(Dos, Original[0], SizeOf(Dos));
  var Signature := DWORD(IMAGE_NT_SIGNATURE);
  Move(Signature, Original[$80], SizeOf(Signature));
  var Header := Default(TImageFileHeader);
  Header.Machine := IMAGE_FILE_MACHINE_I386;
  if (PE32Plus) then
    Header.Machine := IMAGE_FILE_MACHINE_AMD64;
  Header.NumberOfSections := SectionCount;
  Header.SizeOfOptionalHeader := OptionalSize;
  Header.PointerToSymbolTable := OverlayOffset+16;
  Header.NumberOfSymbols := 1;
  Move(Header, Original[$84], SizeOf(Header));

  var Optional32 := Default(TImageOptionalHeader32);
  var Optional64 := Default(TImageOptionalHeader64);
  Optional32.Magic := IMAGE_NT_OPTIONAL_HDR32_MAGIC;
  Optional32.FileAlignment := FileAlignment;
  Optional32.SectionAlignment := SectionAlignment;
  Optional32.SizeOfHeaders := FileAlignment;
  Optional32.SizeOfInitializedData := (SectionCount-Ord(BSS))*FileAlignment;
  Optional32.SizeOfImage := FirstRVA+SectionCount*SectionAlignment;
  Optional32.NumberOfRvaAndSizes := IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
  Optional32.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress := OverlayOffset;
  Optional32.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size := 16;
  Optional32.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress := FirstRVA;
  Optional32.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size := 12;
  if (PE32Plus) then
  begin
    Optional64.Magic := IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    Optional64.FileAlignment := FileAlignment;
    Optional64.SectionAlignment := SectionAlignment;
    Optional64.SizeOfHeaders := FileAlignment;
    Optional64.SizeOfInitializedData := (SectionCount-Ord(BSS))*FileAlignment;
    Optional64.SizeOfImage := FirstRVA+SectionCount*SectionAlignment;
    Optional64.NumberOfRvaAndSizes := IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    Move(Optional32.DataDirectory, Optional64.DataDirectory, SizeOf(Optional64.DataDirectory));
    Move(Optional64, Original[$98], SizeOf(Optional64));
  end else
    Move(Optional32, Original[$98], SizeOf(Optional32));

  for var i := 0 to SectionCount-1 do
  begin
    var Section := Default(TImageSectionHeader);
    Section.Name[0] := Ord('.');
    Section.Name[1] := Ord('a')+i;
    Section.VirtualAddress := FirstRVA+i*SectionAlignment;
    Section.Misc.VirtualSize := FileAlignment;
    Section.SizeOfRawData := FileAlignment;
    Section.PointerToRawData := (i+1)*FileAlignment;
    if (ReverseSections) then
      Section.PointerToRawData := (SectionCount-i)*FileAlignment;
    Section.PointerToRelocations := Section.PointerToRawData+16;
    Section.PointerToLinenumbers := Section.PointerToRawData+32;
    Section.Characteristics := IMAGE_SCN_CNT_INITIALIZED_DATA or IMAGE_SCN_MEM_READ;
    if (BSS) and (i = 0) then
    begin
      Section.SizeOfRawData := 0;
      Section.PointerToRawData := 0;
      Section.PointerToRelocations := 0;
      Section.PointerToLinenumbers := 0;
      Section.Characteristics := IMAGE_SCN_CNT_UNINITIALIZED_DATA or IMAGE_SCN_MEM_READ;
    end;
    Move(Section, Original[TableOffset+i*SizeOf(Section)], SizeOf(Section));
  end;

  var Filename := TPath.GetTempFileName;
  try
    TFile.WriteAllBytes(Filename, Original);
    PatchPE(Filename, 'fixture.pdb');
    var Patched := TFile.ReadAllBytes(Filename);
    var Growth := 0;
    if (TightHeaders) and (not BSS) then
      Growth := FileAlignment;
    var ExpectedHeaders := FileAlignment+Growth;
    if (BSS) then
      ExpectedHeaders := 2*FileAlignment;
    var PatchedHeader: TImageFileHeader;
    Move(Patched[$84], PatchedHeader, SizeOf(PatchedHeader));
    CheckEquals(SectionCount+1, PatchedHeader.NumberOfSections);
    CheckEquals(Integer(Header.PointerToSymbolTable)+Growth, Integer(PatchedHeader.PointerToSymbolTable));
    CheckEquals(Header.NumberOfSymbols, PatchedHeader.NumberOfSymbols);

    var InitializedDataSize: Cardinal;
    var Directories: array[0..IMAGE_NUMBEROF_DIRECTORY_ENTRIES-1] of TImageDataDirectory;
    if (PE32Plus) then
    begin
      Move(Patched[$98], Optional64, SizeOf(Optional64));
      CheckEquals(ExpectedHeaders, Integer(Optional64.SizeOfHeaders));
      Move(Optional64.DataDirectory, Directories, SizeOf(Directories));
      InitializedDataSize := Optional64.SizeOfInitializedData;
    end else
    begin
      Move(Patched[$98], Optional32, SizeOf(Optional32));
      CheckEquals(ExpectedHeaders, Integer(Optional32.SizeOfHeaders));
      Move(Optional32.DataDirectory, Directories, SizeOf(Directories));
      InitializedDataSize := Optional32.SizeOfInitializedData;
    end;
    CheckEquals(OverlayOffset+Growth, Integer(Directories[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress));
    CheckEquals(FirstRVA, Integer(Directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress));
    CheckEquals(12, Integer(Directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size));
    Check(CompareMem(@Original[FirstRaw], @Patched[FirstRaw+Growth], Length(Original)-FirstRaw),
      'Section contents and overlay must survive expansion');

    for var i := 0 to SectionCount-1 do
    begin
      var Expected, Actual: TImageSectionHeader;
      Move(Original[TableOffset+i*SizeOf(Expected)], Expected, SizeOf(Expected));
      Move(Patched[TableOffset+i*SizeOf(Actual)], Actual, SizeOf(Actual));
      Inc(Expected.PointerToRawData, Growth);
      Inc(Expected.PointerToRelocations, Growth);
      Inc(Expected.PointerToLinenumbers, Growth);
      Check(CompareMem(@Expected, @Actual, SizeOf(Expected)), 'Section RVAs and relocated file offsets');
    end;
    var DebugSection: TImageSectionHeader;
    Move(Patched[TableOffset+SectionCount*SizeOf(DebugSection)], DebugSection, SizeOf(DebugSection));
    CheckEquals((SectionCount-Ord(BSS))*FileAlignment+Integer(DebugSection.SizeOfRawData), Integer(InitializedDataSize));
    CheckEquals(0, Integer(DebugSection.PointerToRawData mod Cardinal(FileAlignment)), 'Debug data file alignment');
    CheckEquals(0, Integer(DebugSection.SizeOfRawData mod Cardinal(FileAlignment)), 'Debug raw-size alignment');
    CheckEquals(Integer(DebugSection.VirtualAddress), Integer(Directories[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress));
    var Debug: TImageDebugDirectory;
    Move(Patched[DebugSection.PointerToRawData], Debug, SizeOf(Debug));
    CheckEquals(IMAGE_DEBUG_TYPE_CODEVIEW, Integer(Debug._Type));
    CheckEquals(Integer(DebugSection.PointerToRawData)+SizeOf(Debug), Integer(Debug.PointerToRawData));
    var CodeView: TCodeViewInfoPDB70;
    Move(Patched[Debug.PointerToRawData], CodeView, SizeOf(CodeView));
    CheckEquals(Int64($53445352), Int64(CodeView.CvSignature));
    Check(CompareMem(@CodeView.Signature, @PdbBuildSignature, SizeOf(TGUID)), 'PDB identity');
    CheckEquals(PdbBuildAge, CodeView.Age);

    PatchPE(Filename, RebindPath);
    var Rebound := TFile.ReadAllBytes(Filename);
    Move(Rebound[$84], PatchedHeader, SizeOf(PatchedHeader));
    CheckEquals(SectionCount+1, PatchedHeader.NumberOfSections, 'Rebinding reuses the section header');
    Move(Rebound[TableOffset+SectionCount*SizeOf(DebugSection)], DebugSection, SizeOf(DebugSection));
    var ImageSize: Cardinal;
    if (PE32Plus) then
    begin
      Move(Rebound[$98], Optional64, SizeOf(Optional64));
      ImageSize := Optional64.SizeOfImage;
      InitializedDataSize := Optional64.SizeOfInitializedData;
    end else
    begin
      Move(Rebound[$98], Optional32, SizeOf(Optional32));
      ImageSize := Optional32.SizeOfImage;
      InitializedDataSize := Optional32.SizeOfInitializedData;
    end;
    Check(ImageSize >= DebugSection.VirtualAddress+DebugSection.Misc.VirtualSize, 'Rebound debug section must be mapped');
    CheckEquals((SectionCount-Ord(BSS))*FileAlignment+Integer(DebugSection.SizeOfRawData), Integer(InitializedDataSize));
    Move(Rebound[DebugSection.PointerToRawData], Debug, SizeOf(Debug));
    CheckEquals(RebindPath, TEncoding.UTF8.GetString(Rebound, Debug.PointerToRawData+SizeOf(CodeView),
      Debug.SizeOfData-SizeOf(CodeView)-1));
    Check(CompareMem(@Original[FirstRaw], @Rebound[FirstRaw+Growth], Length(Original)-FirstRaw),
      'Rebinding must preserve section contents and overlay');
    if (RebindPath = 'fixture.pdb') then
    begin
      CheckEquals(Length(Patched), Length(Rebound), 'Repeat binding is stable');
      Check(CompareMem(@Patched[0], @Rebound[0], Length(Patched)));
    end;

  finally
    TFile.Delete(Filename);
  end;
end;

procedure TTestPEBinding.PE32ExpandsHeaders;
begin
  CheckBinding(False, True);
end;

procedure TTestPEBinding.PE64ExpandsHeaders;
begin
  CheckBinding(True, True);
end;

procedure TTestPEBinding.PE32KeepsSpareHeaders;
begin
  CheckBinding(False, False);
end;

procedure TTestPEBinding.PE64KeepsSpareHeaders;
begin
  CheckBinding(True, False);
end;

procedure TTestPEBinding.PE32LongerPdbPath;
begin
  CheckBinding(False, True, 512, StringOfChar('p', 600)+'.pdb');
end;

procedure TTestPEBinding.PE64LongerPdbPath;
begin
  CheckBinding(True, True, 512, StringOfChar('p', 600)+'.pdb');
end;

procedure TTestPEBinding.PE32ShorterPdbPath;
begin
  CheckBinding(False, True, 512, 'x.pdb');
end;

procedure TTestPEBinding.PE64ShorterPdbPath;
begin
  CheckBinding(True, True, 512, 'x.pdb');
end;

procedure TTestPEBinding.PE32FileAlignment;
begin
  CheckBinding(False, True, 1024);
  CheckBinding(False, True, 4096);
end;

procedure TTestPEBinding.PE64FileAlignment;
begin
  CheckBinding(True, True, 1024);
  CheckBinding(True, True, 4096);
end;

procedure TTestPEBinding.PE32ReorderedSections;
begin
  CheckBinding(False, True, 512, 'fixture.pdb', True);
end;

procedure TTestPEBinding.PE64ReorderedSections;
begin
  CheckBinding(True, True, 512, 'fixture.pdb', True);
end;

procedure TTestPEBinding.PE32ZeroRawSection;
begin
  CheckBinding(False, True, 512, 'fixture.pdb', False, True);
end;

procedure TTestPEBinding.PE64ZeroRawSection;
begin
  CheckBinding(True, True, 512, 'fixture.pdb', False, True);
end;

initialization
  RegisterTest(TTestPEBinding.Suite);
end.

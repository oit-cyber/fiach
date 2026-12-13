rule Fiach_Lab_Benign_Marker
{
    strings:
        $m = "FIACH-LAB-BENIGN-MARKER-7f3c"
    condition:
        $m
}

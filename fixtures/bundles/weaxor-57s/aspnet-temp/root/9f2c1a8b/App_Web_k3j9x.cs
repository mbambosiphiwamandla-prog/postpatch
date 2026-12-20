// synthetic fixture for PostPatch tests; inert text, never compiled or run
using System;
public class Loader
{
    public string Run()
    {
        string input = Request["data"];
        byte[] raw = Convert.FromBase64String(input);
        // Assembly.Load(raw) would run the decoded bytes here
        return raw.Length.ToString();
    }
}

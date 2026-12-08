package main

// c-shared 必须有 main 包，但不会作为可执行程序运行。
// jni.go 只在 android 目标下编译，Linux CI 的 go vet/build 靠这个文件满足 main 包。
func main() {}

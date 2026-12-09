source_filename = "probe_test.metal"

define void @probe_test_kernel() {
  ret void
}

define <4 x float> @probe_test_vertex(<4 x float> %position) {
  ret <4 x float> %position
}

!air.kernel = !{!0}
!0 = !{ptr @probe_test_kernel, !1, !2}
!1 = !{}
!2 = !{}
!air.vertex = !{!3}
!3 = !{ptr @probe_test_vertex, !4, !5}
!4 = !{!6}
!6 = !{!"air.position", !"air.arg_type_name", !"float4", !"air.arg_name", !"position"}
!5 = !{!7}
!7 = !{i32 0, !"air.vertex_input", !"air.location_index", i32 0, i32 1, !"air.arg_type_name", !"float4", !"air.arg_name", !"position"}
